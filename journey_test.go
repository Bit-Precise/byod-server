package byodserver

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPostgresJourney(t *testing.T) {
	f := newSplitFixture(t)
	ctx := context.Background()
	s, store := f.control, f.control.ExamStore
	cookie := randomToken(32)
	if _, err := store.db.Exec("INSERT INTO byod_user_sessions(token_hash,user_id,expires_at) VALUES($1,$2,now()+interval '1 hour')", digestToken(cookie), f.user.ID); err != nil {
		t.Fatal(err)
	}
	wire := make(chan []byte, 12)
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		wire <- body
	}))
	defer mock.Close()
	if err := s.EnableDiagnosticsForAll(fakeDSN); err != nil {
		t.Fatal(err)
	}
	defer s.CloseDiagnostics()
	d := s.diagnostics
	d.endpoint = mock.URL
	install, visit := strings.Repeat("a", 32), strings.Repeat("b", 32)
	headers := func(r *http.Request) {
		r.Header.Set("X-BYOD-Installation", install)
		r.Header.Set("X-BYOD-Visit", visit)
		r.Header.Set("Content-Type", "application/json")
	}
	read := func(op string, auth bool) map[string]string {
		t.Helper()
		var b []byte
		select {
		case b = <-wire:
		case <-time.After(3 * time.Second):
			t.Fatalf("missing %s", op)
		}
		for _, private := range []string{install, visit, cookie, f.user.ID, *f.user.Subject, f.session.ID, f.session.AttemptID} {
			if bytes.Contains(b, []byte(private)) {
				t.Fatal("raw identifier in Sentry envelope")
			}
		}
		var event struct {
			User     map[string]string
			Tags     map[string]string
			Contexts struct{ Trace struct{ Op string } }
		}
		if err := json.Unmarshal(bytes.Split(b, []byte("\n"))[2], &event); err != nil {
			t.Fatal(err)
		}
		if event.Contexts.Trace.Op != op {
			t.Fatalf("got %q want %q", event.Contexts.Trace.Op, op)
		}
		want := ""
		if auth {
			want = correlationID("user", f.user.ID)
		}
		if event.User["id"] != want || event.Tags["user.id"] != want {
			t.Fatal("unexpected user context")
		}
		return event.Tags
	}
	startup := func(body string) *http.Request {
		r := httptest.NewRequest("POST", s.ExamOrigin+diagnosticPath+"/startup", strings.NewReader(body))
		headers(r)
		return r
	}
	setup := startup(`{"schema":1,"component":"installer","stage":"install","reason":"completed","browser_version":"160.0.8195.45","timings_ms":[1,2,3,4,5,6]}`)
	setup.Header.Set("X-BYOD-Setup", "2")
	checkDiagnostic(t, s, setup, 202)
	read("installer.install", false)
	if read("installer.install", false)["installation_id"] != correlationID("Installation", install) {
		t.Fatal("missing setup correlation")
	}
	for _, v := range []string{visit, strings.Repeat("c", 32)} {
		r := startup(`{"schema":1,"component":"exam_ui","stage":"startup","reason":"completed","browser_version":"160.0.8195.45","timings_ms":[33,12]}`)
		r.Header.Set("X-BYOD-Startup", "1")
		r.Header.Set("Origin", s.ExamOrigin)
		r.Header.Set("X-BYOD-Visit", v)
		checkDiagnostic(t, s, r, 202)
		read("browser.startup", false)
	}
	grant := diagnosticRequest(s, diagnosticPath+"/grant", "{}", cookie, "")
	headers(grant)
	var g struct{ Nonce string }
	if err := json.Unmarshal(checkDiagnostic(t, s, grant, 200).Body.Bytes(), &g); err != nil {
		t.Fatal(err)
	}
	post := func(n int, stage, component, durations, session string) {
		t.Helper()
		login, nonce := cookie, ""
		if component == "network" {
			login, nonce = "", g.Nonce
		}
		body := fmt.Sprintf(`{"schema":1,"event_id":"%032x","component":"%s","stage":"%s","reason":"completed","timings_ms":%s}`, n, component, stage, durations)
		r := diagnosticRequest(s, diagnosticPath, body, login, nonce)
		if login != "" {
			headers(r)
		}
		r.Header.Set("X-BYOD-Session", session)
		checkDiagnostic(t, s, r, 202)
	}
	post(1, "start", "exam_ui", "[5,6]", f.session.ID)
	tags := read("exam.start", true)
	if tags["exam.id"] != f.session.ExamID || tags["attempt.id"] != correlationID("attempt", f.session.AttemptID) {
		t.Fatal("missing verified attempt")
	}
	post(2, "vless_response", "network", "[6,9,12]", f.session.ID)
	net := read("xhttp.connect", true)
	if net["attempt.id"] != tags["attempt.id"] || net["installation_id"] != tags["installation_id"] {
		t.Fatal("native correlation differs")
	}
	other := newSplitFixture(t)
	post(3, "session_create", "exam_ui", "[20]", other.session.ID)
	if x := read("exam.session_create", false); x["attempt.id"] != "" || x["exam.id"] != "" {
		t.Fatal("foreign attempt attributed")
	}
	if err := s.endWithReason(ctx, f.session, "manual"); err != nil {
		t.Fatal(err)
	}
	post(4, "complete", "exam_ui", "[30]", f.session.ID)
	if x := read("exam.complete", true); x["attempt.id"] != tags["attempt.id"] {
		t.Fatal("submission did not match confirmed attempt")
	}
	off := defaultTraces()
	off["timeline"] = false
	d.selection.Store(&off)
	post(5, "exam_list", "exam_ui", "[1,2]", f.session.ID)
	if x := read("exam.list", false); x["installation_id"] != "" || x["attempt.id"] != "" {
		t.Fatal("timeline disabled")
	}
	get := func(want int) []timelineItem {
		r := httptest.NewRequest("GET", s.ExamOrigin+"/admin/api/users/"+f.user.ID+"/timeline", nil)
		r.AddCookie(&http.Cookie{Name: s.loginCookieName(), Value: cookie})
		w := checkDiagnostic(t, s, r, want)
		if want != 200 {
			return nil
		}
		var result struct{ Events []timelineItem }
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		return result.Events
	}
	get(403)
	if _, err := store.db.Exec("UPDATE byod_users SET platform_admin=true WHERE id=$1", f.user.ID); err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, e := range get(200) {
		counts[e.Operation]++
		if e.Operation == "exam_completed" && e.Attempt != tags["attempt.id"] {
			t.Fatal("audit mismatch")
		}
		if e.Operation == "xhttp.connect" && (e.Duration == nil || *e.Duration != 12) {
			t.Fatal("overlapping durations")
		}
	}
	for _, op := range []string{"installer.install", "browser.startup", "exam.start", "xhttp.connect", "exam.complete", "exam_completed"} {
		if counts[op] != 1 {
			t.Fatalf("wrong %s count: %v", op, counts)
		}
	}
	if counts["exam.list"] != 0 {
		t.Fatal("indexed disabled event")
	}
	if items, err := store.timeline(ctx, other.user.ID, 0); err != nil || len(items) > 0 {
		t.Fatalf("unrelated account: %v, %d", err, len(items))
	}
}

func TestPostgresUserTraceLink(t *testing.T) {
	f := newSplitFixture(t)
	s, db := f.control, f.control.ExamStore.db
	actor := f.user
	ctx := context.Background()
	other, err := s.ExamStore.ResolveIdentity(ctx, OIDCIdentity{Issuer: s.identityIssuer(), Subject: randomToken(14), Name: "Trace fixture"})
	if err != nil {
		t.Fatal(err)
	}
	cookie := randomToken(32)
	if _, err = db.Exec("INSERT INTO byod_user_sessions(token_hash,user_id,expires_at) VALUES($1,$2,now()+interval '1 hour')", digestToken(cookie), actor.ID); err != nil {
		t.Fatal(err)
	}
	link := "/admin/api/users/" + other.ID + "/sentry"
	checkDiagnostic(t, s, httptest.NewRequest("GET", link, nil), 401)
	get := func(path string, status int) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", path, nil)
		req.AddCookie(&http.Cookie{Name: s.loginCookieName(), Value: cookie})
		return checkDiagnostic(t, s, req, status)
	}
	get(link, 403)
	if _, err = db.Exec("UPDATE byod_users SET platform_admin=true WHERE id=$1", actor.ID); err != nil {
		t.Fatal(err)
	}
	result := get("/admin/api/users?q="+other.ID, 200)
	var users []User
	if json.Unmarshal(result.Body.Bytes(), &users) != nil || len(users) != 1 || users[0].ID != other.ID || result.Header().Get("X-Total-Count") != "1" {
		t.Fatal("exact ID filter does not match count and page")
	}
	response := get(link+"?project=3&query=other&redirect=https://other.invalid", 302)
	var timeline struct {
		ID string `json:"sentry_user"`
	}
	if err := json.Unmarshal(get("/admin/api/users/"+other.ID+"/timeline", 200).Body.Bytes(), &timeline); err != nil || timeline.ID != correlationID("user", other.ID) {
		t.Fatal("incorrect timeline id")
	}
	want := "https://sentry.nj.cs.ac.cn:10062/organizations/sentry/explore/traces/?mode=samples&project=2&query=user.id%3A" + timeline.ID + "&statsPeriod=30d&table=trace"
	if response.Header().Get("Location") != want || response.Header().Get("Referrer-Policy") != "no-referrer" || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("incorrect Sentry redirect or privacy headers")
	}
	get("/admin/api/users/absent/sentry", 404)
	if _, err = db.Exec("UPDATE byod_users SET issuer='https://other.invalid' WHERE id=$1", other.ID); err != nil {
		t.Fatal(err)
	}
	get(link, 404)
}
