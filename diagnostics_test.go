package byodserver

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const pilotID = "test_user_12345678901234"
const diagnosticFixtureJSON = `{"schema":1,"component":"exam_ui","stage":"exam_list","reason":"http_5xx","event_id":"1234567812344234a123456789abcdef","http_status":503,"browser_version":"160.0.8195.45","diagnostic_ref":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","steps":[{"stage":"account_lookup","result":"ok","elapsed_ms":1},{"stage":"exam_list","result":"failed","elapsed_ms":500}]}`
const fakeDSN = "https://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa@sentry.nj.cs.ac.cn/2"

func diagnosticService(t *testing.T, handler http.HandlerFunc) *Service {
	t.Helper()
	relay := httptest.NewServer(handler)
	t.Cleanup(relay.Close)
	s, _ := NewService("https://exam.cs.ac.cn", "https://example.org", []byte("test secret"))
	d := &diagnosticSink{endpoint: relay.URL, key: strings.Repeat("a", 32), release: "test",
		allowed: map[string]bool{pilotID: true},
		account: func(r *http.Request) (User, string, error) {
			c, err := r.Cookie(s.loginCookieName())
			if err != nil {
				return User{}, "", err
			}
			return User{ID: c.Value}, c.Value, nil
		},
		active: func(_ context.Context, h []byte) bool { return bytes.Equal(h, digestToken(pilotID)) }}
	d.start()
	s.diagnostics = d
	t.Cleanup(s.CloseDiagnostics)
	return s
}

func diagnosticRequest(s *Service, path, body, user, nonce string) *http.Request {
	r := httptest.NewRequest("POST", s.ExamOrigin+path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if user != "" {
		r.AddCookie(&http.Cookie{Name: s.loginCookieName(), Value: user})
		r.Header.Set("Origin", s.ExamOrigin)
		r.Header.Set("X-CSRF-Token", s.csrfToken(user))
	}
	if nonce != "" {
		r.Header.Set("Authorization", "Diagnostic "+nonce)
	}
	r.Header.Set("X-Request-ID", "attacker@example.org")
	r.Header.Set("Referer", "https://exam.cs.ac.cn/?token=never-export")
	r.Header.Set("User-Agent", "never-export")
	return r
}

func checkDiagnostic(t *testing.T, s *Service, r *http.Request, status int) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != status {
		t.Fatalf("diagnostic status=%d want %d", w.Code, status)
	}
	return w
}

func testGrant(t *testing.T, s *Service, cookie string) string {
	w := checkDiagnostic(t, s, diagnosticRequest(s, diagnosticPath+"/grant", "{}", cookie, ""), 200)
	var grant struct{ Nonce string }
	if json.Unmarshal(w.Body.Bytes(), &grant) != nil || len(grant.Nonce) != 43 {
		t.Fatal("invalid grant")
	}
	return grant.Nonce
}

func TestDiagnosticPrivacyAndDedupe(t *testing.T) {
	requests := make(chan string, 8)
	s := diagnosticService(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		requests <- fmt.Sprint(r.Header) + "\n" + string(b)
		w.WriteHeader(200)
	})
	post := func(body string, code int) {
		checkDiagnostic(t, s, diagnosticRequest(s, diagnosticPath, body, pilotID, ""), code)
	}
	for _, field := range []string{"url", "email", "session_id", "headers", "user", "message", "ticket", "token", "dsn", "stacktrace", "extra", "ip_address", "cookie", "answer", "attachment"} {
		post(strings.Replace(diagnosticFixtureJSON, `"schema":1`, `"schema":1,"`+field+`":"secret"`, 1), 400)
	}
	for _, bad := range []string{
		diagnosticFixtureJSON + "{}",
		strings.Replace(diagnosticFixtureJSON, "exam_list", "https://exam/secret", 1),
		strings.Replace(diagnosticFixtureJSON, "account_lookup", "student@example.org", 1),
		strings.Replace(diagnosticFixtureJSON, "160.0.8195.45", "email@example.org", 1),
		strings.Replace(diagnosticFixtureJSON, `"elapsed_ms":1`, `"elapsed_ms":1,"url":"secret"`, 1),
		strings.Replace(diagnosticFixtureJSON, `"schema":1`, `"schema":1,"actual_route":"secret"`, 1),
	} {
		post(bad, 400)
	}
	post(strings.Repeat(" ", 8193), 413)
	post(diagnosticFixtureJSON, 202)
	post(diagnosticFixtureJSON, 202)
	select {
	case wire := <-requests:
		for _, secret := range []string{"never-export", "attacker@", "student@", pilotID, "bbbbbbbbbb", "X-Request-Id", "Referer", "Cookie", "Authorization", "X-Csrf-Token"} {
			if strings.Contains(wire, secret) {
				t.Errorf("leaked %s", secret)
			}
		}
		lines := strings.Split(strings.TrimSpace(wire), "\n")
		var event map[string]any
		if len(lines) != 4 || json.Unmarshal([]byte(lines[3]), &event) != nil || event["message"] != "BYOD exam_ui.exam_list.http_5xx" || event["breadcrumbs"] == nil || event["release"] != "byod-exam-ui@test" {
			t.Fatal("bad envelope")
		}
	case <-time.After(time.Second):
		t.Fatal("delivery timed out")
	}
	select {
	case <-requests:
		t.Fatal("duplicated event")
	case <-time.After(80 * time.Millisecond):
	}
}

func TestDiagnosticAuthAndLimits(t *testing.T) {
	s := diagnosticService(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	req := func() *http.Request { return diagnosticRequest(s, diagnosticPath, diagnosticFixtureJSON, pilotID, "") }
	disabled := &Service{}
	checkDiagnostic(t, disabled, req(), 404)
	s.Role = "data"
	checkDiagnostic(t, s, req(), 404)
	s.Role = "control"
	checkDiagnostic(t, s, diagnosticRequest(s, diagnosticPath, diagnosticFixtureJSON, "", ""), 401)
	checkDiagnostic(t, s, diagnosticRequest(s, diagnosticPath, diagnosticFixtureJSON, "other", ""), 403)
	for k, v := range map[string]string{"X-CSRF-Token": "wrong", "Origin": "https://other.example", "Authorization": "Bearer exam-ticket"} {
		r := req()
		r.Header.Set(k, v)
		checkDiagnostic(t, s, r, 403)
	}
	nonce := testGrant(t, s, pilotID)
	native := strings.NewReplacer("exam_ui", "browser", "exam_list", "renderer", "http_5xx", "crash").Replace(diagnosticFixtureJSON)
	checkDiagnostic(t, s, diagnosticRequest(s, diagnosticPath, native, pilotID, ""), 400)
	checkDiagnostic(t, s, diagnosticRequest(s, diagnosticPath, diagnosticFixtureJSON, "", nonce), 400)
	checkDiagnostic(t, s, diagnosticRequest(s, diagnosticPath, native, "", nonce), 202)
	checkDiagnostic(t, s, diagnosticRequest(s, diagnosticPath, native, "", randomToken(32)), 401)
	d := s.diagnostics
	d.mu.Lock()
	d.grants[string(digestToken(nonce))] = diagnosticGrant{sessionHash: digestToken(pilotID), expires: time.Now().Add(-time.Second)}
	d.mu.Unlock()
	checkDiagnostic(t, s, diagnosticRequest(s, diagnosticPath, native, "", nonce), 401)
	for i := 0; i < 18; i++ {
		testGrant(t, s, pilotID)
	}
	checkDiagnostic(t, s, diagnosticRequest(s, diagnosticPath+"/grant", "{}", pilotID, ""), 429)
}

func TestDiagnosticRelayIsolated(t *testing.T) {
	var other atomic.Int32
	next := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { other.Add(1) }))
	defer next.Close()
	entered := make(chan bool, 1)
	release := make(chan bool)
	s := diagnosticService(t, func(w http.ResponseWriter, r *http.Request) {
		entered <- true
		<-release
		http.Redirect(w, r, next.URL, 307)
	})
	defer close(release)
	checkDiagnostic(t, s, diagnosticRequest(s, diagnosticPath, diagnosticFixtureJSON, pilotID, ""), 202)
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("no attempt")
	}
	// The relay is still blocked. Serving a separate call must make progress.
	checkDiagnostic(t, s, diagnosticRequest(s, diagnosticPath, diagnosticFixtureJSON, pilotID, ""), 202)
	release <- true
	time.Sleep(100 * time.Millisecond)
	if other.Load() != 0 {
		t.Fatal("followed relay redirect")
	}
}

func TestDiagnosticDSNPinned(t *testing.T) {
	s := &Service{ExamStore: &PostgresStore{}}
	for _, dsn := range []string{"", strings.Replace(fakeDSN, "https", "http", 1), fakeDSN + "3", fakeDSN + "?test", strings.Replace(fakeDSN, ".nj.", ".bad.", 1)} {
		if s.EnableDiagnostics(dsn, pilotID) == nil {
			t.Fatal("accepted wrong DSN")
		}
	}
	if s.EnableDiagnostics(fakeDSN, "*") == nil {
		t.Fatal("unrestricted pilot")
	}
}

func TestDiagnosticPostgres(t *testing.T) {
	f := newSplitFixture(t)
	s := f.control
	cookie := randomToken(32)
	_, err := s.ExamStore.db.Exec("INSERT INTO byod_user_sessions(token_hash,user_id,expires_at) VALUES($1,$2,now()+interval '1 hour')", digestToken(cookie), f.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	dsn := os.Getenv("BYOD_TEST_SENTRY_DSN")
	if dsn == "" {
		dsn = fakeDSN
	}
	if err := s.EnableDiagnostics(dsn, f.user.ID); err != nil {
		t.Fatal(err)
	}
	defer s.CloseDiagnostics()
	received := make(chan bool, 1)
	if dsn == fakeDSN {
		relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { received <- true }))
		defer relay.Close()
		s.diagnostics.endpoint = relay.URL
	}
	nonce := testGrant(t, s, cookie)
	eid, _ := newExamUUID()
	eid = strings.ReplaceAll(eid, "-", "")
	body := fmt.Sprintf(`{"schema":1,"event_id":"%s","component":"network","stage":"vless_response","reason":"early_close","net_error":-100,"actual_route":"tunnel","browser_version":"160.0.8195.45"}`, eid)
	checkDiagnostic(t, s, diagnosticRequest(s, diagnosticPath, body, "", nonce), 202)
	if dsn == fakeDSN {
		select {
		case <-received:
		case <-time.After(2 * time.Second):
			t.Fatal("not received")
		}
	} else {
		t.Logf("synthetic event id=%s", eid)
		time.Sleep(3 * time.Second)
	}
	if _, err = s.ExamStore.db.Exec("DELETE FROM byod_user_sessions WHERE token_hash=$1", digestToken(cookie)); err != nil {
		t.Fatal(err)
	}
	checkDiagnostic(t, s, diagnosticRequest(s, diagnosticPath, body, "", nonce), 401)
	var state string
	var last time.Time
	if err = s.ExamStore.db.QueryRow("SELECT state,last_seen_at FROM byod_sessions WHERE id=$1", f.session.ID).Scan(&state, &last); err != nil || state != "active" || last.Unix() != f.session.LastSeenAt {
		t.Fatalf("unexpected liveness change %v %s", err, state)
	}
}

func TestDiagnosticRelayBackoffAndRestart(t *testing.T) {
	var count atomic.Int32
	out := make(chan time.Time, 5)
	s := diagnosticService(t, func(w http.ResponseWriter, r *http.Request) {
		n := count.Add(1)
		out <- time.Now()
		if n == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(429)
			return
		}
		w.WriteHeader(200)
	})
	nonce := testGrant(t, s, pilotID)
	other := diagnosticService(t, func(w http.ResponseWriter, r *http.Request) { t.Error("stale grant delivered") })
	body := strings.NewReplacer("exam_ui", "browser", "exam_list", "renderer", "http_5xx", "crash").Replace(diagnosticFixtureJSON)
	checkDiagnostic(t, other, diagnosticRequest(other, diagnosticPath, body, "", nonce), 401)
	r := diagnosticRequest(s, diagnosticPath, body, "", nonce)
	r.AddCookie(&http.Cookie{Name: "forbidden", Value: "private"})
	checkDiagnostic(t, s, r, 403)
	checkDiagnostic(t, s, diagnosticRequest(s, diagnosticPath, body, "", nonce), 202)
	receive := func() time.Time {
		select {
		case at := <-out:
			return at
		case <-time.After(4 * time.Second):
			t.Fatal("missing relay call")
		}
		return time.Time{}
	}
	first := receive()
	if receive().Sub(first) < time.Second {
		t.Fatal("Retry-After ignored")
	}
}

func TestDiagnosticWorkerQueueBound(t *testing.T) {
	entered := make(chan bool, 1)
	stop := make(chan struct{})
	s := diagnosticService(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case entered <- true:
		default:
		}
		<-stop
	})
	defer close(stop)
	post := func(id int, status int) {
		body := strings.Replace(diagnosticFixtureJSON, "1234567812344234a123456789abcdef", fmt.Sprintf("%032x", id), 1)
		checkDiagnostic(t, s, diagnosticRequest(s, diagnosticPath, body, pilotID, ""), status)
	}
	post(1, 202)
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("worker did not start")
	}
	for i := 0; i < cap(s.diagnostics.queue); i++ {
		s.diagnostics.queue <- diagnostic{ID: fmt.Sprintf("%032x", i+100)}
	}
	post(2, 503)
}
func TestDiagnosticRefAndLowCardinality(t *testing.T) {
	s := diagnosticService(t, func(w http.ResponseWriter, r *http.Request) {})
	req := httptest.NewRequest("GET", s.ExamOrigin+"/auth/me", nil)
	req.Header.Set("X-Request-ID", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	ref := w.Header().Get("X-BYOD-Diagnostic-Ref")
	if !diagnosticID.MatchString(ref) || ref == req.Header.Get("X-Request-ID") {
		t.Fatalf("missing independent reference, status %d", w.Code)
	}
	s.diagMetrics = &diagnosticMetrics{totals: map[string][5]uint64{}}
	s.countControl("/v1/sessions/private-name/start", 503, time.Now().Add(-4*time.Second))
	s.countControl("/v1/sessions/private-name/events", 200, time.Now())
	s.countControl("/v1/browser/diagnostics", 500, time.Now())
	if len(s.diagMetrics.totals) != 1 || s.diagMetrics.totals["start.server_error"][2] != 1 {
		t.Fatal("unexpected metrics dimensions")
	}
}

func TestAllUsersAndInstallerDiagnostics(t *testing.T) {
	wire := make(chan []byte, 8)
	s := diagnosticService(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		wire <- append([]byte(fmt.Sprint(r.Header)), b...)
	})
	const message = `{"schema":1,"component":"installer","stage":"setup","reason":"started","browser_version":"160.0.8195.45"}`
	req := func(body string) *http.Request {
		r := httptest.NewRequest("POST", s.ExamOrigin+diagnosticPath+"/startup", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-BYOD-Setup", "1")
		r.Header.Set("User-Agent", "private@invalid.test")
		r.Header.Set("X-Request-ID", "untrusted")
		return r
	}
	checkDiagnostic(t, s, req(message), 404)
	s.diagnostics.allUsers = true
	for _, name := range []string{"Origin", "Referer", "Cookie", "Authorization"} {
		r := req(message)
		r.Header.Set(name, "private")
		checkDiagnostic(t, s, r, 403)
	}
	for _, bad := range []string{
		message + message, strings.Replace(message, "setup", "private", 1),
		strings.Replace(message, "started", "completed", 1),
		strings.Replace(message, "160.0.8195.45", "student-email", 1),
		strings.Replace(message, "installer", "network", 1),
		strings.Replace(message, "{", `{"event_id":"1234567812344234a123456789abcdef",`, 1),
		strings.Replace(message, "{", `{"path":"private",`, 1),
	} {
		checkDiagnostic(t, s, req(bad), 400)
	}
	checkDiagnostic(t, s, req(strings.Repeat(" ", 513)), 413)
	checkDiagnostic(t, s, req(message), 202)
	select {
	case b := <-wire:
		for _, secret := range []string{"private", "untrusted", "Cookie", "Referer", "Authorization", "user_id"} {
			if bytes.Contains(b, []byte(secret)) {
				t.Fatalf("startup leaked %s", secret)
			}
		}
		for _, required := range []string{"BYOD installer.setup.started", `"level":"info"`, `"environment":"production"`, "byod-setup@160.0.8195.45"} {
			if !bytes.Contains(b, []byte(required)) {
				t.Fatalf("absent field %s", required)
			}
		}
	case <-time.After(2 * time.Second):
		t.Fatal("startup not received")
	}
	r := req(strings.NewReplacer("installer", "exam_ui", "setup", "account_lookup", "started", "network").Replace(message))
	r.Header.Del("X-BYOD-Setup")
	r.Header.Set("X-BYOD-Startup", "1")
	r.Header.Set("Origin", s.ExamOrigin)
	checkDiagnostic(t, s, r, 202)
	checkDiagnostic(t, s, diagnosticRequest(s, diagnosticPath, diagnosticFixtureJSON, "other", ""), 202)
	checkDiagnostic(t, s, diagnosticRequest(s, diagnosticPath, diagnosticFixtureJSON, "", ""), 401)
}
