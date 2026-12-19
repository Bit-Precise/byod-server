package byodserver

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

type perfEvent struct {
	User     map[string]string
	Type     string
	ID       string `json:"event_id"`
	Contexts struct {
		Trace struct {
			TraceID    string `json:"trace_id"`
			SpanID     string `json:"span_id"`
			Op, Status string
		}
	}
	Start time.Time `json:"start_timestamp"`
	End   time.Time `json:"timestamp"`
	Spans []struct {
		Op      string
		Start   time.Time `json:"start_timestamp"`
		End     time.Time `json:"timestamp"`
		Parent  string    `json:"parent_span_id"`
		TraceID string    `json:"trace_id"`
	}
}

func traceRecorder(t *testing.T) (http.HandlerFunc, func() perfEvent) {
	t.Helper()
	wire := make(chan []byte, 30)
	return func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			wire <- b
		}, func() perfEvent {
			t.Helper()
			var b []byte
			select {
			case b = <-wire:
			case <-time.After(3 * time.Second):
				t.Fatal("no envelope")
			}
			for _, private := range []string{"private", "student@", "untrusted", "127.0.0.1", "never-export", "https://", "byod_user", "csrf_token", pilotID} {
				if bytes.Contains(b, []byte(private)) {
					t.Fatalf("private data in envelope: %q", private)
				}
			}
			var ev perfEvent
			parts := bytes.Split(b, []byte("\n"))
			if len(parts) != 4 || json.Unmarshal(parts[2], &ev) != nil {
				t.Fatal("malformed envelope")
			}
			if ev.Type == "transaction" {
				if len(ev.Spans) == 0 || ev.Start.After(ev.End) || !diagnosticID.MatchString(ev.Contexts.Trace.TraceID) {
					t.Fatal("invalid trace")
				}
				for _, span := range ev.Spans {
					if span.TraceID != ev.Contexts.Trace.TraceID || span.Parent != ev.Contexts.Trace.SpanID || span.Start.Before(ev.Start) || span.End.After(ev.End) || span.Start.After(span.End) {
						t.Fatal("invalid span")
					}
				}
			}
			return ev
		}
}

func TestBrowserTraceBoundaries(t *testing.T) {
	relay, read := traceRecorder(t)
	s := diagnosticService(t, relay)
	s.diagnostics.allUsers = true
	nonce := testGrant(t, s, pilotID)
	startup := func(stage, ms string, want int) {
		r := httptest.NewRequest("POST", s.ExamOrigin+diagnosticPath+"/startup", strings.NewReader(fmt.Sprintf(`{"schema":1,"component":"exam_ui","stage":"%s","reason":"completed","browser_version":"160.0.8195.45","timings_ms":%s}`, stage, ms)))
		r.Header.Set("Origin", s.ExamOrigin)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-BYOD-Startup", "1")
		checkDiagnostic(t, s, r, want)
	}
	startup("startup", "[1]", 400)
	startup("startup", "[-1,1]", 400)
	startup("entry", "[240001]", 400)
	startup("startup", "[504,102]", 202)
	tx := read()
	if tx.Contexts.Trace.Op != "browser.startup" || tx.End.Sub(tx.Start) != 606*time.Millisecond || len(tx.Spans) != 2 {
		t.Fatal("startup timings")
	}
	seq := 0
	post := func(component, stage, reason, times, extra string, want int) {
		seq++
		body := fmt.Sprintf(`{"schema":1,"event_id":"%032x","component":"%s","stage":"%s","reason":"%s","timings_ms":%s%s}`, seq, component, stage, reason, times, extra)
		user, token := "", nonce
		if component == "exam_ui" {
			user, token = pilotID, ""
		}
		checkDiagnostic(t, s, diagnosticRequest(s, diagnosticPath, body, user, token), want)
	}
	post("network", "vless_response", "completed", "[4,5,3]", "", 400)
	post("network", "vless_response", "completed", "[4,5,6]", `,"url":"private"`, 400)
	post("exam_ui", "exam_list", "completed", "[5,6]", `,"trace_id":"ffffffffffffffffffffffffffffffff"`, 400)
	post("browser", "startup", "previous_crash", "[6000]", `,"age_seconds":1799`, 400)
	post("network", "vless_response", "completed", "[100,170,200]", "", 202)
	tx = read()
	if len(tx.Spans) != 3 || tx.End.Sub(tx.Start) != 200*time.Millisecond || tx.Spans[0].Start != tx.Spans[1].Start || tx.Spans[2].Start != tx.Spans[1].End {
		t.Fatal("parallel tunnel spans")
	}
	post("exam_ui", "exam_list", "completed", "[11,20]", "", 202)
	if read().Contexts.Trace.Op != "exam.list" {
		t.Fatal("list missing")
	}
	post("exam_ui", "start", "completed", "[45,12]", "", 202)
	if read().Contexts.Trace.Op != "exam.start" {
		t.Fatal("start missing")
	}
	post("browser", "startup", "previous_crash", "[13000]", `,"age_seconds":22`, 202)
	problem, crash := read(), read()
	if problem.Type == "transaction" || problem.Contexts.Trace.TraceID != crash.Contexts.Trace.TraceID || crash.Contexts.Trace.Op != "browser.crash" || crash.End.Sub(crash.Start) != 13*time.Second || time.Since(crash.End) < 21*time.Second {
		t.Fatal("crash correlation")
	}
	settings := defaultTraces()
	settings["startup"] = false
	settings["xhttp"] = false
	s.diagnostics.selection.Store(&settings)
	startup("entry", "[40]", 202)
	post("network", "vless_response", "completed", "[10,20,30]", "", 202)
	post("network", "vless_response", "early_close", "[7]", "", 202)
	if got := read(); got.Type == "transaction" || got.Contexts.Trace.TraceID != "" {
		t.Fatal("disabled trace should preserve existing error only")
	}
	post("exam_ui", "exam_list", "completed", "[7,8]", "", 202)
	if read().Contexts.Trace.Op != "exam.list" {
		t.Fatal("unrelated switch affected")
	}
}

func TestPostgresTraceSettingsAndLogin(t *testing.T) {
	f := newSplitFixture(t)
	s := f.control
	relay, read := traceRecorder(t)
	mock := httptest.NewServer(relay)
	defer mock.Close()
	if err := s.EnableDiagnosticsForAll(fakeDSN); err != nil {
		t.Fatal(err)
	}
	defer s.CloseDiagnostics()
	s.diagnostics.endpoint = mock.URL
	store := s.ExamStore.db
	cookie := randomToken(32)
	if _, err := store.Exec("INSERT INTO byod_user_sessions(token_hash,user_id,expires_at) VALUES($1,$2,now()+interval '1 hour')", digestToken(cookie), f.user.ID); err != nil {
		t.Fatal(err)
	}
	path := "/admin/api/trace-settings"
	settings := defaultTraces()
	put := func(csrf bool, want int) {
		raw, _ := json.Marshal(settings)
		r := httptest.NewRequest("PUT", path, bytes.NewReader(raw))
		r.AddCookie(&http.Cookie{Name: s.loginCookieName(), Value: cookie})
		r.Header.Set("Origin", s.ExamOrigin)
		r.Header.Set("Content-Type", "application/json")
		if csrf {
			r.Header.Set("X-CSRF-Token", s.csrfToken(cookie))
		}
		checkDiagnostic(t, s, r, want)
	}
	put(true, 403)
	if _, err := store.Exec("UPDATE byod_users SET platform_admin=true WHERE id=$1", f.user.ID); err != nil {
		t.Fatal(err)
	}
	put(false, 403)
	delete(settings, "xhttp")
	put(true, 400)
	settings["xhttp"] = false
	put(true, 200)
	defer store.Exec("DELETE FROM byod_trace_settings")
	var fresh diagnosticSink
	if err := s.loadTraceSettings(&fresh); err != nil || fresh.traceEnabled("xhttp") || !fresh.traceEnabled("login") {
		t.Fatal("settings did not persist")
	}
	html := checkDiagnostic(t, s, httptest.NewRequest("GET", "/", nil), 200).Body.String()
	if !strings.Contains(html, `data-traces="installer startup login exam_list exam_start crash exam_complete timeline device"`) {
		t.Fatal("incorrect settings in HTML")
	}
	s.DevAuth = true
	begin := httptest.NewRequest("GET", "/auth/login?trace=1&return_to="+url.QueryEscape("grips://exam.cs.ac.cn/?auth=1"), nil)
	redirect := checkDiagnostic(t, s, begin, 302)
	loc, _ := url.Parse(redirect.Header().Get("Location"))
	state := loc.Query().Get("state")
	req := httptest.NewRequest("GET", "/auth/callback?code=private&state="+url.QueryEscape(state), nil)
	for _, c := range redirect.Result().Cookies() {
		req.AddCookie(c)
	}
	w := httptest.NewRecorder()
	if !s.finishUserLogin(w, req, state, "private") || w.Code != 303 {
		t.Fatalf("login failed %d", w.Code)
	}
	tx := read()
	if tx.Contexts.Trace.Op != "browser.login" || len(tx.Spans) != 3 || !diagnosticID.MatchString(tx.User["id"]) {
		t.Fatal("login timings")
	}
}
