package byodserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// Run with BYOD_TEST_DATABASE_URL against an isolated test database. The
// normal unit suite remains database-free, while this verifies the exact
// transaction boundaries used by a multi-replica deployment.
func TestPostgresExamLifecycle(t *testing.T) {
	databaseURL := os.Getenv("BYOD_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("BYOD_TEST_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := MigratePostgres(ctx, databaseURL); err != nil {
		t.Fatal(err)
	}
	store, err := OpenPostgresStore(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	const examID = "integration-lifecycle"
	_ = store.DeleteExam(ctx, examID)
	if err := store.UpsertExamDetailsWithCode(ctx, examID, "ABC12345", "https://source.example", "active", nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := store.SetStudentDetails(ctx, examID, "oidc:student-42", "Student", true); err != nil {
		t.Fatal(err)
	}
	service, err := NewService("https://exam.cs.ac.cn", "https://source.example", []byte("integration-secret"))
	if err != nil {
		t.Fatal(err)
	}
	service.DevAuth = true
	service.ExamStore = store
	// The current browser flow logs in before creating an exam session.
	// Seed the durable login cookie instead of the removed code-entry flow.
	user, err := store.ResolveIdentity(ctx, OIDCIdentity{Issuer: service.identityIssuer(), Subject: "oidc:student-42", Name: "Student"})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetParticipant(ctx, examID, user.ID, true, user.ID); err != nil {
		t.Fatal(err)
	}
	login := randomToken(32)
	if _, err := store.db.ExecContext(ctx, `INSERT INTO byod_user_sessions(token_hash,user_id,expires_at)VALUES($1,$2,now()+interval '1 hour')`, digestToken(login), user.ID); err != nil {
		t.Fatal(err)
	}
	createRequest := func() *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/v1/sessions", strings.NewReader(`{"exam_id":"integration-lifecycle"}`))
		r.AddCookie(&http.Cookie{Name: service.loginCookieName(), Value: login})
		return r
	}
	create := httptest.NewRecorder()
	service.ServeHTTP(create, createRequest())
	if create.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", create.Code, create.Body.String())
	}
	var session map[string]string
	if err := json.Unmarshal(create.Body.Bytes(), &session); err != nil {
		t.Fatal(err)
	}
	start := httptest.NewRecorder()
	startRequest := httptest.NewRequest(http.MethodPost, "/v1/sessions/"+session["session_id"]+"/start", nil)
	startRequest.Header.Set("Authorization", "Bearer "+session["browser_token"])
	service.ServeHTTP(start, startRequest)
	if start.Code != http.StatusOK {
		t.Fatalf("start: %d %s", start.Code, start.Body.String())
	}
	// A fresh Service has an empty in-memory session map. The browser token
	// must still authorize the durable session after a process restart.
	restarted, err := NewService("https://exam.cs.ac.cn", "https://source.example", []byte("integration-secret"))
	if err != nil {
		t.Fatal(err)
	}
	restarted.DevAuth = true
	restarted.ExamStore = store
	restored := httptest.NewRecorder()
	restoredRequest := httptest.NewRequest(http.MethodGet, "/v1/sessions/"+session["session_id"], nil)
	restoredRequest.Header.Set("Authorization", "Bearer "+session["browser_token"])
	restarted.ServeHTTP(restored, restoredRequest)
	if restored.Code != http.StatusOK {
		t.Fatalf("restored session: %d %s", restored.Code, restored.Body.String())
	}
	complete := httptest.NewRecorder()
	completeRequest := httptest.NewRequest(http.MethodPost, "/v1/exams/"+examID+"/complete", nil)
	completeRequest.Header.Set("Authorization", "Bearer "+session["browser_token"])
	service.ServeHTTP(complete, completeRequest)
	if complete.Code != http.StatusOK {
		t.Fatalf("complete: %d %s", complete.Code, complete.Body.String())
	}
	second := httptest.NewRecorder()
	service.ServeHTTP(second, createRequest())
	if second.Code != http.StatusGone {
		t.Fatalf("completed student re-entered: %d %s", second.Code, second.Body.String())
	}
}

func TestPostgresStudentSignOutWithoutExams(t *testing.T) {
	s := newSplitFixture(t).control
	ctx := context.Background()
	user, err := s.ExamStore.ResolveIdentity(ctx, OIDCIdentity{Issuer: s.identityIssuer(), Subject: randomToken(12), Name: "Unassigned student"})
	if err != nil {
		t.Fatal(err)
	}
	login := randomToken(32)
	if _, err := s.ExamStore.db.ExecContext(ctx, `INSERT INTO byod_user_sessions(token_hash,user_id,expires_at) VALUES($1,$2,now()+interval '1 hour')`, digestToken(login), user.ID); err != nil {
		t.Fatal(err)
	}
	request := func(method, path, csrf string, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, nil)
		r.AddCookie(&http.Cookie{Name: s.loginCookieName(), Value: login})
		r.Header.Set("Origin", s.ExamOrigin)
		r.Header.Set("X-CSRF-Token", csrf)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s returned %d, want %d", method, path, w.Code, want)
		}
		return w
	}
	request(http.MethodPost, "/auth/logout", "", http.StatusForbidden)
	exams := request(http.MethodGet, "/v1/exams/available", "", http.StatusOK)
	if strings.TrimSpace(exams.Body.String()) != "[]" {
		t.Fatal("expected an empty array for a student without exams")
	}
	request(http.MethodPost, "/auth/logout", s.csrfToken(login), http.StatusNoContent)
	request(http.MethodGet, "/auth/me", "", http.StatusUnauthorized)
}
