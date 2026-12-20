package byodserver

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestPostgresRescheduleExam(t *testing.T) {
	f := newSplitFixture(t)
	ctx := context.Background()
	s := f.control
	store, id := s.ExamStore, f.session.ExamID
	exam, ok, err := store.GetExam(ctx, id)
	if err != nil || !ok {
		t.Fatalf("get exam: %v", err)
	}
	if err := store.SetExamAdmin(ctx, id, f.user.ID, true, f.user.ID); err != nil {
		t.Fatal(err)
	}
	login := randomToken(32)
	if _, err := store.db.ExecContext(ctx, `INSERT INTO byod_user_sessions(token_hash,user_id,expires_at) VALUES($1,$2,now()+interval '1 hour')`, digestToken(login), f.user.ID); err != nil {
		t.Fatal(err)
	}
	edit := func(fields map[string]any, want string) StoredExam {
		t.Helper()
		fields["name"], fields["hashtag"], fields["base_url"], fields["policy"] = "Renamed", exam.Hashtag, exam.BaseURL, exam.Policy
		r := httptest.NewRequest(http.MethodPatch, "/admin/api/exams/"+id, bytes.NewReader(canonicalJSON(fields)))
		r.AddCookie(&http.Cookie{Name: s.loginCookieName(), Value: login})
		r.Header.Set("Origin", s.ExamOrigin)
		r.Header.Set("X-CSRF-Token", s.csrfToken(login))
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		var saved StoredExam
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &saved) != nil || saved.State != want {
			t.Fatalf("expected %s, got %d %s", want, w.Code, w.Body.String())
		}
		return saved
	}
	now := time.Now().UTC().Truncate(time.Second)
	past, future := now.Add(-time.Hour), now.Add(time.Hour)
	edit(map[string]any{"ends_at": past}, "ended")
	if saved := edit(map[string]any{}, "ended"); saved.EndsAt == nil || !saved.EndsAt.Equal(past) {
		t.Fatal("omitted end time changed")
	}
	edit(map[string]any{"ends_at": future}, "active")
	if _, err := s.examWindow(ctx, id, gateStart); err != nil {
		t.Fatalf("extended exam rejected entry: %v", err)
	}
	if expired, err := store.ExpireSessions(ctx, id, now); err != nil || len(expired) != 0 {
		t.Fatalf("stale expiry affected reopened exam: %v", err)
	}
	if err := s.checkStudentEligibility(ctx, id, *f.user.Subject); err != nil {
		t.Fatalf("unsubmitted student denied: %v", err)
	}
	// Even if a legacy record has a future deadline but is already ended,
	// editing unrelated fields must not reopen it.
	if err := store.SetExamState(ctx, id, "ended"); err != nil {
		t.Fatal(err)
	}
	edit(map[string]any{"ends_at": future}, "ended")
	edit(map[string]any{"starts_at": future, "ends_at": nil}, "scheduled")
	if _, err := s.examWindow(ctx, id, gateStart); err != ErrExamNotStarted {
		t.Fatalf("future exam gate: %v", err)
	}
	edit(map[string]any{"starts_at": past}, "active")
	edit(map[string]any{"ends_at": now}, "ended")
	if _, err := s.examWindow(ctx, id, gateStart); err != ErrExamEnded {
		t.Fatalf("expired exam gate: %v", err)
	}
	edit(map[string]any{"ends_at": nil}, "active")
	if err := s.checkStudentEligibility(ctx, id, *f.user.Subject); err != ErrExamAlreadyDone {
		t.Fatalf("rescheduling lost completion: %v", err)
	}
	if session, err := store.GetSession(ctx, f.session.ID); err != nil || session.State != "ended" {
		t.Fatalf("old session reopened: %v", err)
	}
}

func TestPostgresEditingDraftNeverPublishesIt(t *testing.T) {
	s := newSplitFixture(t).control
	ctx := context.Background()
	end := time.Now().Add(-time.Hour)
	x, err := s.ExamStore.CreateExam(ctx, "draft-"+randomToken(8), "https://source.example", nil, &end, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.examWindow(ctx, x.ID, gateStart); err != ErrExamNotPublished {
		t.Fatalf("expired draft gate: %v", err)
	}
	saved, err := s.ExamStore.UpdateExamNamed(ctx, x.ID, x.Name, x.Hashtag, x.BaseURL, nil, nil, nil)
	if err != nil || saved.State != "draft" {
		t.Fatalf("unexpected draft edit: %v, %v", saved, err)
	}
}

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

	adminUser, err := store.ResolveIdentity(ctx, OIDCIdentity{Issuer: service.identityIssuer(), Subject: "oidc:exam-admin-1", Name: "Exam Admin"})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetExamAdmin(ctx, examID, adminUser.ID, true, adminUser.ID); err != nil {
		t.Fatal(err)
	}
	adminLogin := randomToken(32)
	if _, err := store.db.ExecContext(ctx, `INSERT INTO byod_user_sessions(token_hash,user_id,expires_at)VALUES($1,$2,now()+interval '1 hour')`, digestToken(adminLogin), adminUser.ID); err != nil {
		t.Fatal(err)
	}
	resetPath := "/admin/api/exams/" + examID + "/participants/" + user.ID + "/reset-completion"
	badMethod := httptest.NewRecorder()
	badMethodReq := httptest.NewRequest(http.MethodGet, resetPath, nil)
	badMethodReq.AddCookie(&http.Cookie{Name: service.loginCookieName(), Value: adminLogin})
	service.ServeHTTP(badMethod, badMethodReq)
	if badMethod.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET reset-completion: %d %s", badMethod.Code, badMethod.Body.String())
	}
	resetRec := httptest.NewRecorder()
	resetReq := httptest.NewRequest(http.MethodPost, resetPath, nil)
	resetReq.AddCookie(&http.Cookie{Name: service.loginCookieName(), Value: adminLogin})
	resetReq.Header.Set("Origin", service.ExamOrigin)
	resetReq.Header.Set("X-CSRF-Token", service.csrfToken(adminLogin))
	service.ServeHTTP(resetRec, resetReq)
	if resetRec.Code != http.StatusOK {
		t.Fatalf("POST reset-completion: %d %s", resetRec.Code, resetRec.Body.String())
	}
	var resetBody struct {
		ExamID string `json:"exam_id"`
		UserID string `json:"user_id"`
		Reset  bool   `json:"reset"`
	}
	if err := json.Unmarshal(resetRec.Body.Bytes(), &resetBody); err != nil || !resetBody.Reset || resetBody.UserID != user.ID {
		t.Fatalf("unexpected reset payload: %s (%v)", resetRec.Body.String(), err)
	}
	reentry := httptest.NewRecorder()
	service.ServeHTTP(reentry, createRequest())
	if reentry.Code != http.StatusCreated {
		t.Fatalf("student could not re-enter after reset-completion: %d %s", reentry.Code, reentry.Body.String())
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
