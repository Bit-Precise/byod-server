package byodserver

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func auditTestEvent() BrowserAuditEvent {
	return BrowserAuditEvent{ClientEventID: "11111111-1111-4111-8111-111111111111", Type: "page_navigation", ObservedAtMS: time.Now().UnixMilli(), URL: "https://user:secret@cs101.gbu.edu.cn/paper?token=secret#private", NavigationID: "42", Route: "tunnel", RouteReason: "network", Outcome: "committed", HTTPStatus: 200}
}
func auditRequest(s *Service, session *Session, events ...BrowserAuditEvent) *httptest.ResponseRecorder {
	body, _ := json.Marshal(map[string]any{"events": events})
	r := httptest.NewRequest(http.MethodPost, "/v1/sessions/"+session.ID+"/events", bytes.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+session.BrowserToken)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}
func TestBrowserAuditIdempotentSanitizedAndNotHeartbeat(t *testing.T) {
	s, _ := NewService("https://exam.cs.ac.cn", "https://source.example", nil)
	session := &Session{ID: "session", AttemptID: "attempt", BrowserSessionID: "browser", BrowserToken: "token", ExamID: "exam", Subject: "student", State: "active", LastSeenAt: time.Now().Add(-10 * time.Minute).Unix()}
	s.sessions[session.ID] = session
	before := session.LastSeenAt
	for range 2 {
		if w := auditRequest(s, session, auditTestEvent()); w.Code != 200 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
	}
	events := s.events[session.ID]
	if len(events) != 1 || events[0].AttemptID != "attempt" || events[0].Audit.URL != "https://cs101.gbu.edu.cn/paper" {
		t.Fatalf("bad audit: %+v", events)
	}
	if session.LastSeenAt != before || session.State != "active" || session.ViolationCount != 0 || len(s.completions) != 0 {
		t.Fatal("audit changed lifecycle")
	}
	session.State = "ended"
	event := BrowserAuditEvent{ClientEventID: "22222222-2222-4222-8222-222222222222", Type: "exam_left", ObservedAtMS: time.Now().UnixMilli(), Reason: "tab_closed"}
	if w := auditRequest(s, session, event); w.Code != 200 {
		t.Fatalf("late leave rejected: %s", w.Body)
	}
	if session.State != "ended" || session.LastSeenAt != before {
		t.Fatal("late event revived session")
	}
}
func TestBrowserAuditValidationAndSessionBinding(t *testing.T) {
	s, _ := NewService("https://exam.cs.ac.cn", "https://source.example", nil)
	session := &Session{ID: "session", BrowserToken: "secret", Subject: "student", State: "active"}
	s.sessions[session.ID] = session
	for _, mutate := range []func(*BrowserAuditEvent){
		func(e *BrowserAuditEvent) { e.Type = "fetch" },
		func(e *BrowserAuditEvent) { e.Type = "exam_completed" },
		func(e *BrowserAuditEvent) { e.Route = "fake" },
		func(e *BrowserAuditEvent) { e.RouteReason = "cache" },
		func(e *BrowserAuditEvent) { e.URL = "javascript:secret" },
		func(e *BrowserAuditEvent) { e.URL = strings.Repeat("x", 8193) },
		func(e *BrowserAuditEvent) { e.ClientEventID = "../session" },
		func(e *BrowserAuditEvent) { e.ObservedAtMS = 0 },
		func(e *BrowserAuditEvent) { e.Reason = "started" },
	} {
		e := auditTestEvent()
		mutate(&e)
		if w := auditRequest(s, session, e); w.Code != 400 {
			t.Fatalf("invalid event accepted: %+v %d", e, w.Code)
		}
	}
	impostor := *session
	impostor.BrowserToken = "wrong"
	if w := auditRequest(s, &impostor, auditTestEvent()); w.Code != 401 {
		t.Fatalf("bad token %d", w.Code)
	}
	impostor.ID = "other"
	if w := auditRequest(s, &impostor, auditTestEvent()); w.Code != 401 {
		t.Fatal("cross-session audit")
	}
	events := make([]BrowserAuditEvent, 33)
	if w := auditRequest(s, session, events...); w.Code != 400 {
		t.Fatal("unbounded batch")
	}
	e := auditTestEvent()
	e.ClientEventID = "invalid"
	if w := auditRequest(s, session, auditTestEvent(), e); w.Code != 400 || len(s.events[session.ID]) != 0 {
		t.Fatal("batch not atomic")
	}
	session.State = "authenticated"
	if w := auditRequest(s, session, auditTestEvent()); w.Code != 409 {
		t.Fatal("audit before exam")
	}
	session.State = "active"
	session.auditWindow = time.Now().Unix()
	session.auditCount = 600
	if w := auditRequest(s, session, auditTestEvent()); w.Code != 429 {
		t.Fatal("rate limit missing")
	}
}
func TestBrowserAuditNavigationKinds(t *testing.T) {
	for _, pair := range [][2]string{{"none", "cache"}, {"none", "same_document"}, {"none", "back_forward_cache"}, {"unknown", "service_worker"}, {"unknown", "not_connected"}, {"direct", "network"}, {"proxy", "network"}} {
		e := auditTestEvent()
		e.Route, e.RouteReason = pair[0], pair[1]
		if err := validateBrowserAudit(&e); err != nil {
			t.Fatal(err)
		}
	}
	e := auditTestEvent()
	e.Type = "page_redirect"
	e.Outcome = "redirect"
	e.RedirectURL = "https://iaaa.gbu.edu.cn/auth?code=secret#frag"
	if err := validateBrowserAudit(&e); err != nil || e.RedirectURL != "https://iaaa.gbu.edu.cn/auth" {
		t.Fatalf("redirect: %+v %v", e, err)
	}
	for _, pair := range [][2]string{
		{"window_blur", "deactivated"},
		{"window_focus", "activated"},
		{"window_visibility", "occluded"},
		{"window_visibility", "hidden"},
		{"window_visibility", "visible"},
		{"fullscreen_entered", "entered"},
		{"fullscreen_exited", "exited"},
	} {
		w := BrowserAuditEvent{
			ClientEventID: "33333333-3333-4333-8333-333333333333",
			Type:          pair[0],
			Reason:        pair[1],
			ObservedAtMS:  time.Now().UnixMilli(),
			URL:           "https://cs101.gbu.edu.cn/paper?secret=1#frag",
		}
		if err := validateBrowserAudit(&w); err != nil || w.URL != "https://cs101.gbu.edu.cn/paper" {
			t.Fatalf("window state %v: %+v %v", pair, w, err)
		}
		w.Reason = "started"
		if err := validateBrowserAudit(&w); err == nil {
			t.Fatalf("mismatched reason accepted for %s", pair[0])
		}
	}
}
func TestPostgresBrowserAuditRetryAfterRestart(t *testing.T) {
	f := newSplitFixture(t)
	session := f.session
	before := session.LastSeenAt
	e := auditTestEvent()
	if w := auditRequest(f.control, session, e); w.Code != 200 {
		t.Fatalf("store: %d %s", w.Code, w.Body)
	}
	f.control.sessions = make(map[string]*Session)
	if w := auditRequest(f.control, session, e); w.Code != 200 {
		t.Fatalf("retry: %d %s", w.Code, w.Body)
	}
	events, err := f.control.ExamStore.ListEvents(context.Background(), session.ID)
	if err != nil || len(events) != 1 || events[0].Audit == nil || events[0].Audit.URL != "https://cs101.gbu.edu.cn/paper" {
		t.Fatalf("stored: %+v %v", events, err)
	}
	stored, err := f.control.ExamStore.GetSession(context.Background(), session.ID)
	if err != nil || stored.LastSeenAt.Unix() != before || stored.ViolationCount != 0 || stored.State != "active" {
		t.Fatalf("audit altered session: %+v %v", stored, err)
	}
	// The API reads durable history, including after the in-memory cache resets.
	r := httptest.NewRequest(http.MethodGet, "/v1/sessions/"+session.ID+"/events", nil)
	r.Header.Set("Authorization", "Bearer "+session.BrowserToken)
	w := httptest.NewRecorder()
	f.control.ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"route":"tunnel"`) {
		t.Fatalf("history: %s", w.Body)
	}
}
