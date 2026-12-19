package byodserver

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	_ "github.com/lib/pq"
	"net/url"
	"strings"
	"time"
)

type PostgresStore struct {
	db          *sql.DB
	AdminEmails map[string]bool
}

func (s *PostgresStore) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

type StoredExam struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Hashtag string `json:"hashtag"`
	// ExamCode is retained in the durable model only for migrations from the
	// former code-entry flow. It is deliberately not part of any API response;
	// students choose from the exams assigned to their OIDC identity.
	ExamCode  string         `json:"-"`
	BaseURL   string         `json:"base_url"`
	State     string         `json:"state"`
	StartsAt  *time.Time     `json:"starts_at,omitempty"`
	EndsAt    *time.Time     `json:"ends_at,omitempty"`
	Policy    map[string]any `json:"policy,omitempty"`
	UpdatedAt string         `json:"updated_at,omitempty"`
}

// AvailableExam is the student-facing projection. Students select an exam
// after OIDC based on their durable participant assignment.
type AvailableExam struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Hashtag   string     `json:"hashtag"`
	BaseURL   string     `json:"base_url"`
	State     string     `json:"state"`
	StartsAt  *time.Time `json:"starts_at,omitempty"`
	EndsAt    *time.Time `json:"ends_at,omitempty"`
	Completed bool       `json:"completed"`
}
type StoredStudent struct {
	Subject     string `json:"subject"`
	DisplayName string `json:"display_name"`
	Enabled     bool   `json:"enabled"`
}
type StoredSession struct {
	ID               string    `json:"id"`
	ExamID           string    `json:"exam_id"`
	AttemptID        string    `json:"-"`
	BrowserSessionID string    `json:"-"`
	Subject          string    `json:"subject"`
	State            string    `json:"state"`
	CreatedAt        time.Time `json:"created_at"`
	LastSeenAt       time.Time `json:"last_seen_at"`
	ViolationCount   int       `json:"violation_count"`
}

// sessionFromStored converts the durable representation into the in-memory
// protocol representation. BrowserToken is deliberately supplied by the
// caller and is never read back from PostgreSQL: only its SHA-256 digest is
// persisted.
func sessionFromStored(x StoredSession, browserToken string) *Session {
	return &Session{
		ID: x.ID, AttemptID: x.AttemptID, BrowserSessionID: x.BrowserSessionID,
		ExamID: x.ExamID, Subject: x.Subject, State: x.State,
		CreatedAt: x.CreatedAt.Unix(), LastSeenAt: x.LastSeenAt.Unix(),
		ViolationCount: x.ViolationCount, BrowserToken: browserToken,
	}
}

type StoredTunnelTicket struct {
	SessionID  string
	ExamID     string
	EndpointID string
	ExpiresAt  time.Time
}

func OpenPostgresStore(ctx context.Context, databaseURL string) (*PostgresStore, error) {
	db, err := sql.Open("postgres", databaseURL)
	if err != nil {
		return nil, err
	}
	// Each role has its own bounded pool; long-lived tunnels do not consume
	// one database connection per stream.
	db.SetMaxOpenConns(16)
	db.SetMaxIdleConns(4)
	db.SetConnMaxLifetime(30 * time.Minute)
	if err = db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &PostgresStore{db: db, AdminEmails: make(map[string]bool)}, nil
}

// MigratePostgres applies the schema required by the BYOD server. Migrations
// run from the Helm init container so the application never mutates the schema
// while it is serving requests.
func MigratePostgres(ctx context.Context, databaseURL string) error {
	db, err := sql.Open("postgres", databaseURL)
	if err != nil {
		return err
	}
	defer db.Close()
	if err = db.PingContext(ctx); err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS byod_schema_migrations(version INTEGER PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS byod_exams(exam_id TEXT PRIMARY KEY,name TEXT NOT NULL DEFAULT '',exam_code CHAR(8),base_url TEXT NOT NULL,policy_json JSONB NOT NULL DEFAULT '{}'::jsonb,state TEXT NOT NULL DEFAULT 'draft',starts_at TIMESTAMPTZ,ends_at TIMESTAMPTZ,updated_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS byod_exam_students(exam_id TEXT NOT NULL REFERENCES byod_exams(exam_id) ON DELETE CASCADE,subject TEXT NOT NULL,display_name TEXT NOT NULL DEFAULT '',enabled BOOLEAN NOT NULL DEFAULT true,PRIMARY KEY(exam_id,subject));
CREATE TABLE IF NOT EXISTS byod_exam_completions(exam_id TEXT NOT NULL REFERENCES byod_exams(exam_id) ON DELETE CASCADE,subject TEXT NOT NULL,session_id TEXT NOT NULL,completed_at TIMESTAMPTZ NOT NULL DEFAULT now(),PRIMARY KEY(exam_id,subject));
CREATE TABLE IF NOT EXISTS byod_sessions(id TEXT PRIMARY KEY,exam_id TEXT NOT NULL,attempt_id TEXT NOT NULL DEFAULT '',browser_session_id TEXT NOT NULL DEFAULT '',subject TEXT NOT NULL DEFAULT '',state TEXT NOT NULL,created_at TIMESTAMPTZ NOT NULL,last_seen_at TIMESTAMPTZ NOT NULL,violation_count INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS byod_events(id TEXT PRIMARY KEY,session_id TEXT NOT NULL REFERENCES byod_sessions(id) ON DELETE CASCADE,attempt_id TEXT NOT NULL DEFAULT '',browser_session_id TEXT NOT NULL DEFAULT '',type TEXT NOT NULL,severity TEXT NOT NULL,details TEXT NOT NULL DEFAULT '',occurred_at TIMESTAMPTZ NOT NULL);
CREATE TABLE IF NOT EXISTS byod_tunnel_tickets(ticket_hash BYTEA PRIMARY KEY,session_id TEXT NOT NULL REFERENCES byod_sessions(id) ON DELETE CASCADE,exam_id TEXT NOT NULL,endpoint_id TEXT NOT NULL,expires_at TIMESTAMPTZ NOT NULL,used_at TIMESTAMPTZ,created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE INDEX IF NOT EXISTS byod_sessions_exam_created_idx ON byod_sessions(exam_id,created_at DESC);
ALTER TABLE byod_sessions ADD COLUMN IF NOT EXISTS browser_token_hash BYTEA NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS byod_sessions_token_hash_idx ON byod_sessions(browser_token_hash);
CREATE INDEX IF NOT EXISTS byod_events_session_occurred_idx ON byod_events(session_id,occurred_at);
ALTER TABLE byod_events ADD COLUMN IF NOT EXISTS audit JSONB;
CREATE INDEX IF NOT EXISTS byod_tunnel_tickets_session_idx ON byod_tunnel_tickets(session_id,expires_at);
ALTER TABLE byod_exams ADD COLUMN IF NOT EXISTS exam_code CHAR(8);ALTER TABLE byod_exams ADD COLUMN IF NOT EXISTS state TEXT NOT NULL DEFAULT 'draft';ALTER TABLE byod_exams ADD COLUMN IF NOT EXISTS starts_at TIMESTAMPTZ;ALTER TABLE byod_exams ADD COLUMN IF NOT EXISTS ends_at TIMESTAMPTZ;ALTER TABLE byod_sessions ADD COLUMN IF NOT EXISTS attempt_id TEXT NOT NULL DEFAULT '';ALTER TABLE byod_sessions ADD COLUMN IF NOT EXISTS browser_session_id TEXT NOT NULL DEFAULT '';ALTER TABLE byod_events ADD COLUMN IF NOT EXISTS attempt_id TEXT NOT NULL DEFAULT '';ALTER TABLE byod_events ADD COLUMN IF NOT EXISTS browser_session_id TEXT NOT NULL DEFAULT '';
ALTER TABLE byod_exams ADD COLUMN IF NOT EXISTS name TEXT NOT NULL DEFAULT '';
UPDATE byod_exams SET exam_code=upper(substr(md5(exam_id),1,8)) WHERE exam_code IS NULL OR btrim(exam_code)='';
ALTER TABLE byod_exams ALTER COLUMN exam_code SET NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS byod_exams_exam_code_idx ON byod_exams(exam_code);
INSERT INTO byod_schema_migrations(version) VALUES(1) ON CONFLICT DO NOTHING;
`+userSchema+examIdentityMigration)
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, examProfileMigration)
	return err
}

// examIdentityMigration upgrades the original text-keyed exam model without
// losing existing rosters, sessions, completions, or audit data. The old
// exam_id column remains as an internal compatibility key for foreign keys;
// all values are rewritten to the UUID text, while the public hashtag is kept
// separately and may be changed without touching dependent rows.
const examIdentityMigration = `
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM byod_schema_migrations WHERE version=3) THEN
    ALTER TABLE byod_exams ADD COLUMN IF NOT EXISTS id UUID;
    ALTER TABLE byod_exams ADD COLUMN IF NOT EXISTS hashtag TEXT;
    UPDATE byod_exams
       SET id = (substr(md5(exam_id),1,8)||'-'||substr(md5(exam_id),9,4)||'-4'||substr(md5(exam_id),14,3)||'-a'||substr(md5(exam_id),18,3)||'-'||substr(md5(exam_id),21,12))::uuid
     WHERE id IS NULL;
    UPDATE byod_exams SET hashtag=exam_id WHERE hashtag IS NULL OR btrim(hashtag)='';
    ALTER TABLE byod_exams ALTER COLUMN id SET NOT NULL;
    ALTER TABLE byod_exams ALTER COLUMN hashtag SET NOT NULL;

    ALTER TABLE byod_exam_students DROP CONSTRAINT IF EXISTS byod_exam_students_exam_id_fkey;
    ALTER TABLE byod_exam_completions DROP CONSTRAINT IF EXISTS byod_exam_completions_exam_id_fkey;
    ALTER TABLE byod_exam_participants DROP CONSTRAINT IF EXISTS byod_exam_participants_exam_id_fkey;
    ALTER TABLE byod_exam_admins DROP CONSTRAINT IF EXISTS byod_exam_admins_exam_id_fkey;

    UPDATE byod_exam_students c SET exam_id=e.id::text FROM byod_exams e WHERE c.exam_id=e.exam_id;
    UPDATE byod_exam_completions c SET exam_id=e.id::text FROM byod_exams e WHERE c.exam_id=e.exam_id;
    UPDATE byod_exam_participants c SET exam_id=e.id::text FROM byod_exams e WHERE c.exam_id=e.exam_id;
    UPDATE byod_exam_admins c SET exam_id=e.id::text FROM byod_exams e WHERE c.exam_id=e.exam_id;
    UPDATE byod_sessions c SET exam_id=e.id::text FROM byod_exams e WHERE c.exam_id=e.exam_id;
    UPDATE byod_tunnel_tickets c SET exam_id=e.id::text, endpoint_id=e.id::text FROM byod_exams e WHERE c.exam_id=e.exam_id;
    UPDATE byod_exams SET exam_id=id::text;

    ALTER TABLE byod_exams DROP CONSTRAINT IF EXISTS byod_exams_pkey;
    ALTER TABLE byod_exams ADD CONSTRAINT byod_exams_pkey PRIMARY KEY (id);
    CREATE UNIQUE INDEX IF NOT EXISTS byod_exams_exam_id_key ON byod_exams(exam_id);
    CREATE UNIQUE INDEX IF NOT EXISTS byod_exams_hashtag_key ON byod_exams(hashtag);
    ALTER TABLE byod_exam_students ADD CONSTRAINT byod_exam_students_exam_id_fkey FOREIGN KEY (exam_id) REFERENCES byod_exams(exam_id) ON DELETE CASCADE;
    ALTER TABLE byod_exam_completions ADD CONSTRAINT byod_exam_completions_exam_id_fkey FOREIGN KEY (exam_id) REFERENCES byod_exams(exam_id) ON DELETE CASCADE;
    ALTER TABLE byod_exam_participants ADD CONSTRAINT byod_exam_participants_exam_id_fkey FOREIGN KEY (exam_id) REFERENCES byod_exams(exam_id) ON DELETE CASCADE;
    ALTER TABLE byod_exam_admins ADD CONSTRAINT byod_exam_admins_exam_id_fkey FOREIGN KEY (exam_id) REFERENCES byod_exams(exam_id) ON DELETE CASCADE;
    INSERT INTO byod_schema_migrations(version) VALUES(3);
  END IF;
END $$;
`

// examProfileMigration adds the human-readable exam name and OIDC profile
// fields without changing the UUID identity or any dependent rows. Existing
// exams use their hashtag as a safe migration default; administrators can
// immediately replace it with a descriptive name.
const examProfileMigration = `
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM byod_schema_migrations WHERE version=4) THEN
    ALTER TABLE byod_exams ADD COLUMN IF NOT EXISTS name TEXT NOT NULL DEFAULT '';
    UPDATE byod_exams SET name=hashtag WHERE btrim(name)='';
    ALTER TABLE byod_users ADD COLUMN IF NOT EXISTS nickname TEXT NOT NULL DEFAULT '';
    ALTER TABLE byod_users ADD COLUMN IF NOT EXISTS picture TEXT NOT NULL DEFAULT '';
    INSERT INTO byod_schema_migrations(version) VALUES(4);
  END IF;
END $$;
`

func (s *PostgresStore) ListExams(ctx context.Context) ([]StoredExam, error) {
	if err := s.advanceExamStates(ctx); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id::text,name,hashtag,btrim(exam_code),base_url,state,starts_at,ends_at,policy_json,updated_at::text FROM byod_exams ORDER BY name,hashtag`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StoredExam
	for rows.Next() {
		var x StoredExam
		var p []byte
		if err := rows.Scan(&x.ID, &x.Name, &x.Hashtag, &x.ExamCode, &x.BaseURL, &x.State, &x.StartsAt, &x.EndsAt, &p, &x.UpdatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(p, &x.Policy)
		out = append(out, x)
	}
	return out, rows.Err()
}

func (s *PostgresStore) advanceExamStates(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `UPDATE byod_exams SET state=CASE
		WHEN state IN ('scheduled','active') AND ends_at IS NOT NULL AND ends_at <= now() THEN 'ended'
		WHEN state='scheduled' AND (starts_at IS NULL OR starts_at <= now()) THEN 'active'
		ELSE state END, updated_at=now()
		WHERE (state IN ('scheduled','active') AND ends_at IS NOT NULL AND ends_at <= now())
		   OR (state='scheduled' AND (starts_at IS NULL OR starts_at <= now()))`)
	return err
}

// resolveExamID accepts the public UUID and the legacy/user-facing hashtag so
// older browser links keep working while all durable child rows use the UUID
// string as their internal exam key.
func (s *PostgresStore) resolveExamID(ctx context.Context, ref string) (string, error) {
	if !validExamID(ref) {
		return "", errors.New("invalid exam id")
	}
	var id string
	err := s.db.QueryRowContext(ctx, `SELECT id::text FROM byod_exams WHERE id::text=$1 OR hashtag=$1 OR exam_id=$1`, ref).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", sql.ErrNoRows
	}
	return id, err
}

func (s *PostgresStore) scanExam(row scanner) (*StoredExam, error) {
	var x StoredExam
	var p []byte
	if err := row.Scan(&x.ID, &x.Name, &x.Hashtag, &x.ExamCode, &x.BaseURL, &x.State, &x.StartsAt, &x.EndsAt, &p, &x.UpdatedAt); err != nil {
		return nil, err
	}
	_ = json.Unmarshal(p, &x.Policy)
	return &x, nil
}

func validExamName(name string) bool {
	name = strings.TrimSpace(name)
	return name != "" && len(name) <= 256
}

func (s *PostgresStore) validateExamDefinition(name, hashtag, base string, start, end *time.Time, policy map[string]any) (*url.URL, []byte, error) {
	if !validExamName(name) {
		return nil, nil, errors.New("invalid exam name")
	}
	if !validExamHashtag(hashtag) {
		return nil, nil, errors.New("invalid hashtag")
	}
	u, err := parseUpstreamURL(base, true)
	if err != nil {
		return nil, nil, errors.New("invalid base_url: transparent exam upstream must be an HTTPS URL without credentials or fragment")
	}
	if start != nil && end != nil && !start.Before(*end) {
		return nil, nil, ErrExamInvalidWindow
	}
	p := []byte(`{}`)
	if policy != nil {
		if _, err := parseTunnelHosts(policy["tunnel_hosts"]); err != nil {
			return nil, nil, err
		}
		p, err = json.Marshal(policy)
		if err != nil {
			return nil, nil, err
		}
	}
	return u, p, nil
}

// CreateExam is retained for callers of the pre-name store API. New callers
// should use CreateExamNamed so the title and hashtag remain independent.
func (s *PostgresStore) CreateExam(ctx context.Context, hashtag, base string, start, end *time.Time, policy map[string]any) (*StoredExam, error) {
	return s.CreateExamNamed(ctx, hashtag, hashtag, base, start, end, policy)
}

func (s *PostgresStore) CreateExamNamed(ctx context.Context, name, hashtag, base string, start, end *time.Time, policy map[string]any) (*StoredExam, error) {
	u, p, err := s.validateExamDefinition(name, hashtag, base, start, end, policy)
	if err != nil {
		return nil, err
	}
	id, err := newExamUUID()
	if err != nil {
		return nil, err
	}
	code, err := newExamCode()
	if err != nil {
		return nil, err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO byod_exams(id,exam_id,name,hashtag,exam_code,base_url,state,starts_at,ends_at,policy_json) VALUES($1::uuid,$1::text,$2,$3,$4,$5,'draft',$6,$7,$8)`, id, name, hashtag, code, u.String(), start, end, p)
	if err != nil {
		return nil, err
	}
	exam, ok, err := s.GetExam(ctx, id)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, sql.ErrNoRows
	}
	return exam, nil
}

// UpdateExam is retained for callers of the pre-name store API.
func (s *PostgresStore) UpdateExam(ctx context.Context, ref, hashtag, base string, start, end *time.Time, policy map[string]any) (*StoredExam, error) {
	existing, ok, err := s.GetExam(ctx, ref)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, sql.ErrNoRows
	}
	return s.UpdateExamNamed(ctx, existing.ID, existing.Name, hashtag, base, start, end, policy)
}

func (s *PostgresStore) UpdateExamNamed(ctx context.Context, ref, name, hashtag, base string, start, end *time.Time, policy map[string]any) (*StoredExam, error) {
	id, err := s.resolveExamID(ctx, ref)
	if err != nil {
		return nil, err
	}
	u, p, err := s.validateExamDefinition(name, hashtag, base, start, end, policy)
	if err != nil {
		return nil, err
	}
	// Apply the new window and its state together. Only an actual change to
	// the window can reopen an ended exam. Editing never publishes a draft.
	return s.scanExam(s.db.QueryRowContext(ctx, `UPDATE byod_exams SET
		name=$2,hashtag=$3,base_url=$4,starts_at=$5,ends_at=$6,policy_json=$7,updated_at=now(),
		state=CASE
			WHEN state='draft' THEN state
			WHEN state='ended' AND starts_at IS NOT DISTINCT FROM $5 AND ends_at IS NOT DISTINCT FROM $6 THEN state
			WHEN $6 <= now() THEN 'ended'
			WHEN $5 > now() THEN 'scheduled'
			ELSE 'active' END
		WHERE id=$1::uuid
		RETURNING id::text,name,hashtag,btrim(exam_code),base_url,state,starts_at,ends_at,policy_json,updated_at::text`,
		id, name, hashtag, u.String(), start, end, p))
}
func (s *PostgresStore) ListStudents(ctx context.Context, id string) ([]StoredStudent, error) {
	key, err := s.resolveExamID(ctx, id)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT subject,display_name,enabled FROM byod_exam_students WHERE exam_id=$1 ORDER BY subject`, key)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StoredStudent
	for rows.Next() {
		var x StoredStudent
		if err := rows.Scan(&x.Subject, &x.DisplayName, &x.Enabled); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

func (s *PostgresStore) StudentAccess(ctx context.Context, examID, subject string) (configured, enabled bool, err error) {
	examID, err = s.resolveExamID(ctx, examID)
	if err != nil {
		return false, false, err
	}
	var count int
	if err = s.db.QueryRowContext(ctx, `SELECT count(*) FROM byod_exam_students WHERE exam_id=$1`, examID).Scan(&count); err != nil {
		return
	}
	if count == 0 {
		// An empty exam roster never means open enrollment.
		return true, false, nil
	}
	err = s.db.QueryRowContext(ctx, `SELECT enabled FROM byod_exam_students WHERE exam_id=$1 AND subject=$2`, examID, subject).Scan(&enabled)
	if errors.Is(err, sql.ErrNoRows) {
		return true, false, nil
	}
	return true, enabled, err
}
func (s *PostgresStore) SetStudent(ctx context.Context, id, subject string, enabled bool) error {
	return s.SetStudentDetails(ctx, id, subject, "", enabled)
}
func (s *PostgresStore) SetStudentDetails(ctx context.Context, id, subject, name string, enabled bool) error {
	key, err := s.resolveExamID(ctx, id)
	if err != nil || subject == "" || len(subject) > 256 || len(name) > 256 {
		return errors.New("invalid student")
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO byod_exam_students(exam_id,subject,display_name,enabled)VALUES($1,$2,$3,$4)ON CONFLICT(exam_id,subject)DO UPDATE SET display_name=EXCLUDED.display_name,enabled=EXCLUDED.enabled`, key, subject, name, enabled)
	return err
}
func (s *PostgresStore) RemoveStudent(ctx context.Context, id, subject string) error {
	key, err := s.resolveExamID(ctx, id)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `DELETE FROM byod_exam_students WHERE exam_id=$1 AND subject=$2`, key, subject)
	return err
}
func (s *PostgresStore) Close() error { return s.db.Close() }
func (s *PostgresStore) UpsertExam(ctx context.Context, id, base string) error {
	return s.UpsertExamDetails(ctx, id, base, "draft", nil, nil, nil)
}
func (s *PostgresStore) UpsertExamDetails(ctx context.Context, id, base, state string, start, end *time.Time, policy map[string]any) error {
	return s.UpsertExamDetailsWithCode(ctx, id, "", base, state, start, end, policy)
}

// UpsertExamDetails is retained for local/integration callers from the legacy
// API. New administrative writes use CreateExam/UpdateExam and never accept a
// state from the caller.
func (s *PostgresStore) UpsertExamDetailsWithCode(ctx context.Context, id, code, base, state string, start, end *time.Time, policy map[string]any) error {
	code = normalizeExamCode(code)
	if code != "" && !validExamCode(code) {
		return errors.New("invalid exam code")
	}
	if state == "" {
		state = "draft"
	}
	if state != "draft" && state != "scheduled" && state != "active" && state != "ended" {
		return errors.New("invalid state")
	}
	if !validExamHashtag(id) {
		return errors.New("invalid exam hashtag")
	}
	if existing, ok, err := s.GetExam(ctx, id); err != nil {
		return err
	} else if ok {
		u, p, err := s.validateExamDefinition(existing.Name, existing.Hashtag, base, start, end, policy)
		if err != nil {
			return err
		}
		if code == "" {
			code = existing.ExamCode
		}
		_, err = s.db.ExecContext(ctx, `UPDATE byod_exams SET exam_code=$2,base_url=$3,state=$4,starts_at=$5,ends_at=$6,policy_json=$7,updated_at=now() WHERE id=$1`, existing.ID, code, u.String(), state, start, end, p)
		return err
	}
	if !validExamHashtag(id) {
		return errors.New("invalid exam hashtag")
	}
	if _, err := s.CreateExam(ctx, id, base, start, end, policy); err != nil {
		return err
	}
	exam, ok, err := s.GetExam(ctx, id)
	if err != nil || !ok {
		if err == nil {
			err = sql.ErrNoRows
		}
		return err
	}
	if code == "" {
		code = exam.ExamCode
	}
	_, err = s.db.ExecContext(ctx, `UPDATE byod_exams SET exam_code=$2,state=$3 WHERE id::text=$1`, exam.ID, code, state)
	return err
}

func (s *PostgresStore) GetExam(ctx context.Context, id string) (*StoredExam, bool, error) {
	if err := s.advanceExamStates(ctx); err != nil {
		return nil, false, err
	}
	x, err := s.scanExam(s.db.QueryRowContext(ctx, `SELECT id::text,name,hashtag,btrim(exam_code),base_url,state,starts_at,ends_at,policy_json,updated_at::text FROM byod_exams WHERE id::text=$1 OR hashtag=$1 OR exam_id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return x, true, nil
}

func (s *PostgresStore) ExamByCode(ctx context.Context, code string) (*StoredExam, bool, error) {
	if err := s.advanceExamStates(ctx); err != nil {
		return nil, false, err
	}
	x, err := s.scanExam(s.db.QueryRowContext(ctx, `SELECT id::text,name,hashtag,btrim(exam_code),base_url,state,starts_at,ends_at,policy_json,updated_at::text FROM byod_exams WHERE upper(btrim(exam_code))=$1`, normalizeExamCode(code)))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return x, true, nil
}

func (s *PostgresStore) MarkExamEnded(ctx context.Context, id string, now time.Time) error {
	key, err := s.resolveExamID(ctx, id)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `UPDATE byod_exams SET state='ended',updated_at=now() WHERE id=$1::uuid AND state IN ('scheduled','active') AND ends_at IS NOT NULL AND ends_at <= $2`, key, now)
	return err
}

func (s *PostgresStore) SetExamState(ctx context.Context, id, state string) error {
	if state != "draft" && state != "scheduled" && state != "active" && state != "ended" {
		return errors.New("invalid state")
	}
	key, err := s.resolveExamID(ctx, id)
	if err != nil {
		return err
	}
	result, err := s.db.ExecContext(ctx, `UPDATE byod_exams SET state=$2,updated_at=now() WHERE id=$1::uuid AND (state=$2 OR (state='draft' AND $2 IN ('scheduled','active')) OR (state='scheduled' AND $2='active') OR (state='active' AND $2='ended'))`, key, state)
	if err != nil {
		return err
	}
	if count, err := result.RowsAffected(); err != nil {
		return err
	} else if count != 1 {
		return errors.New("invalid exam state transition")
	}
	return nil
}

func (s *PostgresStore) StudentCompleted(ctx context.Context, examID, subject string) (bool, error) {
	key, err := s.resolveExamID(ctx, examID)
	if err != nil {
		return false, err
	}
	var exists bool
	err = s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM byod_exam_completions WHERE exam_id=$1 AND subject=$2)`, key, subject).Scan(&exists)
	return exists, err
}

func (s *PostgresStore) RecordCompletion(ctx context.Context, examID, subject, sessionID string, completedAt time.Time) (bool, error) {
	key, err := s.resolveExamID(ctx, examID)
	if err != nil {
		return false, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	// Serialize activation and completion across replicas using the exam row.
	var locked string
	if err = tx.QueryRowContext(ctx, `SELECT id::text FROM byod_exams WHERE id=$1::uuid FOR UPDATE`, key).Scan(&locked); err != nil {
		return false, err
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO byod_exam_completions(exam_id,subject,session_id,completed_at)VALUES($1,$2,$3,$4)ON CONFLICT(exam_id,subject)DO NOTHING`, key, subject, sessionID, completedAt)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE byod_sessions SET state='ended' WHERE exam_id=$1 AND subject=$2 AND state <> 'ended'`, key, subject); err != nil {
		return false, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE byod_tunnel_tickets SET used_at=$3 WHERE session_id IN (SELECT id FROM byod_sessions WHERE exam_id=$1 AND subject=$2) AND used_at IS NULL`, key, subject, completedAt); err != nil {
		return false, err
	}
	return count == 1, tx.Commit()
}

// ActivateSession rechecks the exam window, roster and completion in one DB
// transaction. A waiting session cannot race another session's submission.
func (s *PostgresStore) ActivateSession(ctx context.Context, sessionID, examID, subject, issuer string) error {
	key, err := s.resolveExamID(ctx, examID)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = lockUsers(ctx, tx); err != nil {
		return err
	}
	var state string
	var start, end *time.Time
	if err = tx.QueryRowContext(ctx, `SELECT state,starts_at,ends_at FROM byod_exams WHERE id=$1::uuid FOR UPDATE`, key).Scan(&state, &start, &end); err != nil {
		return err
	}
	now := time.Now()
	if state == "ended" || (end != nil && !now.Before(*end)) {
		return ErrExamEnded
	}
	if state != "active" && state != "scheduled" {
		return ErrExamNotPublished
	}
	if start != nil && now.Before(*start) {
		return ErrExamNotStarted
	}
	var allowed, completed bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM byod_users u JOIN byod_exam_participants p ON p.user_id=u.id WHERE p.exam_id=$1 AND u.subject=$2 AND u.issuer=$3 AND p.enabled AND u.enabled), EXISTS(SELECT 1 FROM byod_exam_completions WHERE exam_id=$1 AND subject=$2)`, key, subject, issuer).Scan(&allowed, &completed); err != nil {
		return err
	}
	if completed {
		return ErrExamAlreadyDone
	}
	if !allowed {
		return ErrExamStudentDenied
	}
	result, err := tx.ExecContext(ctx, `UPDATE byod_sessions SET state='active',last_seen_at=$4 WHERE id=$1 AND exam_id=$2 AND subject=$3 AND state IN ('authenticated','active')`, sessionID, key, subject, now)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return errors.New("authentication_required")
	}
	return tx.Commit()
}

func (s *PostgresStore) ExpireSessions(ctx context.Context, examID string, now time.Time) ([]StoredSession, error) {
	key, err := s.resolveExamID(ctx, examID)
	if err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	// An administrator may have extended the window since examWindow read it.
	// Serialize expiry with edits so stale requests cannot submit a reopened exam.
	var state string
	if err := tx.QueryRowContext(ctx, `SELECT state FROM byod_exams WHERE id=$1::uuid FOR UPDATE`, key).Scan(&state); err != nil {
		return nil, err
	}
	if state != "ended" {
		return nil, nil
	}
	rows, err := tx.QueryContext(ctx, `UPDATE byod_sessions SET state='ended' WHERE exam_id=$1 AND state IN ('pending','authenticating','authenticated','active') RETURNING id,exam_id,subject,state,created_at,last_seen_at,violation_count`, key)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StoredSession
	for rows.Next() {
		var x StoredSession
		if err := rows.Scan(&x.ID, &x.ExamID, &x.Subject, &x.State, &x.CreatedAt, &x.LastSeenAt, &x.ViolationCount); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	_ = rows.Close()
	for _, session := range out {
		if session.Subject != "" {
			if _, err := tx.ExecContext(ctx, `INSERT INTO byod_exam_completions(exam_id,subject,session_id,completed_at)VALUES($1,$2,$3,$4)ON CONFLICT(exam_id,subject)DO NOTHING`, key, session.Subject, session.ID, now); err != nil {
				return nil, err
			}
		}
	}
	if _, err = tx.ExecContext(ctx, `UPDATE byod_tunnel_tickets SET used_at=$2 WHERE session_id IN (SELECT id FROM byod_sessions WHERE exam_id=$1) AND used_at IS NULL`, key, now); err != nil {
		return nil, err
	}
	return out, tx.Commit()
}
func (s *PostgresStore) DeleteExam(ctx context.Context, id string) error {
	key, err := s.resolveExamID(ctx, id)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `DELETE FROM byod_exams WHERE id=$1::uuid`, key)
	return err
}
func (s *PostgresStore) Upstream(ctx context.Context, id string) (*url.URL, bool, error) {
	key, err := s.resolveExamID(ctx, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, false, nil
		}
		return nil, false, err
	}
	var raw string
	err = s.db.QueryRowContext(ctx, `SELECT base_url FROM byod_exams WHERE id=$1::uuid`, key).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	u, err := url.Parse(raw)
	return u, true, err
}

func (s *PostgresStore) ExamState(ctx context.Context, id string) (string, bool, error) {
	if err := s.advanceExamStates(ctx); err != nil {
		return "", false, err
	}
	key, err := s.resolveExamID(ctx, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", false, nil
		}
		return "", false, err
	}
	var state string
	err = s.db.QueryRowContext(ctx, `SELECT state FROM byod_exams WHERE id=$1::uuid`, key).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return state, true, nil
}

func (s *PostgresStore) Policy(ctx context.Context, id string) (map[string]any, error) {
	key, err := s.resolveExamID(ctx, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	var raw []byte
	if err := s.db.QueryRowContext(ctx, `SELECT policy_json FROM byod_exams WHERE id=$1::uuid`, key).Scan(&raw); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var result map[string]any
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, err
	}
	return result, nil
}
func (s *PostgresStore) SaveSession(ctx context.Context, x *Session) error {
	// Some administrative/state transitions construct a Session without the
	// browser token. Keep the existing digest in that case rather than
	// replacing it with the digest of an empty string.
	tokenHash := []byte{}
	if x.BrowserToken != "" {
		tokenHash = digestToken(x.BrowserToken)
	}
	key, err := s.resolveExamID(ctx, x.ExamID)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO byod_sessions(id,exam_id,attempt_id,browser_session_id,subject,state,created_at,last_seen_at,violation_count,browser_token_hash)VALUES($1,$2,$3,$4,$5,$6,to_timestamp($7),to_timestamp($8),$9,$10)ON CONFLICT(id)DO UPDATE SET subject=EXCLUDED.subject,state=CASE WHEN byod_sessions.state='ended' THEN 'ended' ELSE EXCLUDED.state END,last_seen_at=GREATEST(byod_sessions.last_seen_at,EXCLUDED.last_seen_at),violation_count=EXCLUDED.violation_count,browser_token_hash=CASE WHEN length(EXCLUDED.browser_token_hash)>0 THEN EXCLUDED.browser_token_hash ELSE byod_sessions.browser_token_hash END`, x.ID, key, x.AttemptID, x.BrowserSessionID, x.Subject, x.State, x.CreatedAt, x.LastSeenAt, x.ViolationCount, tokenHash)
	return err
}

// GetSessionByToken restores a session after a process restart. The token is
// compared against a digest in PostgreSQL; the clear-text credential never
// leaves the request handler and is not stored by the server.
func (s *PostgresStore) GetSessionByToken(ctx context.Context, id, browserToken string) (*Session, error) {
	if id == "" || browserToken == "" {
		return nil, sql.ErrNoRows
	}
	var x StoredSession
	err := s.db.QueryRowContext(ctx, `SELECT id,exam_id,attempt_id,browser_session_id,subject,state,created_at,last_seen_at,violation_count FROM byod_sessions WHERE id=$1 AND browser_token_hash=$2`, id, digestToken(browserToken)).Scan(&x.ID, &x.ExamID, &x.AttemptID, &x.BrowserSessionID, &x.Subject, &x.State, &x.CreatedAt, &x.LastSeenAt, &x.ViolationCount)
	if err != nil {
		return nil, err
	}
	return sessionFromStored(x, browserToken), nil
}

// FindSessionByToken is used by the proxy/endpoints that identify a session
// only through the browser credential cookie.
func (s *PostgresStore) FindSessionByToken(ctx context.Context, browserToken string) (*Session, error) {
	if browserToken == "" {
		return nil, sql.ErrNoRows
	}
	var x StoredSession
	err := s.db.QueryRowContext(ctx, `SELECT id,exam_id,attempt_id,browser_session_id,subject,state,created_at,last_seen_at,violation_count FROM byod_sessions WHERE browser_token_hash=$1 ORDER BY created_at DESC LIMIT 1`, digestToken(browserToken)).Scan(&x.ID, &x.ExamID, &x.AttemptID, &x.BrowserSessionID, &x.Subject, &x.State, &x.CreatedAt, &x.LastSeenAt, &x.ViolationCount)
	if err != nil {
		return nil, err
	}
	return sessionFromStored(x, browserToken), nil
}
func (s *PostgresStore) SaveEvent(ctx context.Context, x ExamEvent) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO byod_events(id,session_id,attempt_id,browser_session_id,type,severity,details,occurred_at)VALUES($1,$2,$3,$4,$5,$6,$7,to_timestamp($8))ON CONFLICT(id)DO NOTHING`, x.ID, x.SessionID, x.AttemptID, x.BrowserSessionID, x.Type, x.Severity, x.Details, x.OccurredAt)
	return err
}

func (s *PostgresStore) CreateTunnelTicket(ctx context.Context, hash []byte, sessionID, examID, endpointID string, expiresAt time.Time) error {
	key, err := s.resolveExamID(ctx, examID)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO byod_tunnel_tickets(ticket_hash,session_id,exam_id,endpoint_id,expires_at)VALUES($1,$2,$3,$4,$5)`, hash, sessionID, key, endpointID, expiresAt)
	return err
}

func (s *PostgresStore) RevokeTunnelTickets(ctx context.Context, sessionID string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE byod_tunnel_tickets SET used_at=now() WHERE session_id=$1 AND used_at IS NULL`, sessionID)
	return err
}

func (s *PostgresStore) TouchActiveSession(ctx context.Context, sessionID string, now, maxIdle int64) (bool, error) {
	result, err := s.db.ExecContext(ctx, `UPDATE byod_sessions SET last_seen_at=GREATEST(last_seen_at,to_timestamp($2)) WHERE id=$1 AND state='active' AND last_seen_at>=to_timestamp($3)`, sessionID, now, now-maxIdle)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	return count == 1, err
}

// VLESS carries only a random credential UUID, never a user-selected exam ID.
// The database binds it to the session and exam and enforces expiry/revocation.
func (s *PostgresStore) LookupVLESSCredential(ctx context.Context, hash []byte, issuer string, now time.Time) (StoredTunnelTicket, bool, error) {
	var result StoredTunnelTicket
	// Shared durable authorization is independent of either process's cache.
	// Checking times does not advance the control-plane state machine.
	err := s.db.QueryRowContext(ctx, `SELECT t.session_id,t.exam_id,t.endpoint_id,t.expires_at
FROM byod_tunnel_tickets t JOIN byod_sessions s ON t.session_id=s.id AND t.exam_id=s.exam_id
JOIN byod_exams e ON e.exam_id=t.exam_id
WHERE t.ticket_hash=$1 AND t.used_at IS NULL AND t.expires_at>$2 AND s.state='active'
AND e.state IN ('scheduled','active') AND (e.starts_at IS NULL OR e.starts_at<=$2) AND (e.ends_at IS NULL OR e.ends_at>$2)
AND EXISTS(SELECT 1 FROM byod_users u JOIN byod_exam_participants p ON p.user_id=u.id
           WHERE u.issuer=$3 AND u.subject=s.subject AND u.enabled AND p.exam_id=s.exam_id AND p.enabled)
AND NOT EXISTS(SELECT 1 FROM byod_exam_completions c WHERE c.exam_id=s.exam_id AND c.subject=s.subject)`, hash, now, issuer).Scan(&result.SessionID, &result.ExamID, &result.EndpointID, &result.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return StoredTunnelTicket{}, false, nil
	}
	return result, err == nil, err
}

func (s *PostgresStore) ListSessions(ctx context.Context, id string) ([]StoredSession, error) {
	key, err := s.resolveExamID(ctx, id)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id,exam_id,subject,state,created_at,last_seen_at,violation_count FROM byod_sessions WHERE exam_id=$1 ORDER BY created_at DESC`, key)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StoredSession
	for rows.Next() {
		var x StoredSession
		if err := rows.Scan(&x.ID, &x.ExamID, &x.Subject, &x.State, &x.CreatedAt, &x.LastSeenAt, &x.ViolationCount); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

func (s *PostgresStore) ListAllSessions(ctx context.Context) ([]StoredSession, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,exam_id,subject,state,created_at,last_seen_at,violation_count FROM byod_sessions ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StoredSession
	for rows.Next() {
		var x StoredSession
		if err := rows.Scan(&x.ID, &x.ExamID, &x.Subject, &x.State, &x.CreatedAt, &x.LastSeenAt, &x.ViolationCount); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}
func (s *PostgresStore) GetSession(ctx context.Context, id string) (*StoredSession, error) {
	var x StoredSession
	err := s.db.QueryRowContext(ctx, `SELECT id,exam_id,subject,state,created_at,last_seen_at,violation_count FROM byod_sessions WHERE id=$1`, id).Scan(&x.ID, &x.ExamID, &x.Subject, &x.State, &x.CreatedAt, &x.LastSeenAt, &x.ViolationCount)
	if err != nil {
		return nil, err
	}
	return &x, nil
}
func (s *PostgresStore) ListEvents(ctx context.Context, id string) ([]ExamEvent, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,session_id,attempt_id,browser_session_id,type,severity,details,EXTRACT(EPOCH FROM occurred_at)::bigint,audit FROM byod_events WHERE session_id=$1 ORDER BY occurred_at, audit->>'observed_at_ms', id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanEvents(rows)
}
func (s *PostgresStore) ListAllEvents(ctx context.Context, n int) ([]ExamEvent, error) {
	if n <= 0 || n > 1000 {
		n = 200
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id,session_id,attempt_id,browser_session_id,type,severity,details,EXTRACT(EPOCH FROM occurred_at)::bigint,audit FROM byod_events ORDER BY occurred_at DESC, audit->>'observed_at_ms' DESC, id DESC LIMIT $1`, n)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanEvents(rows)
}

type eventRows interface {
	Next() bool
	Scan(...any) error
	Err() error
}

func scanEvents(rows eventRows) ([]ExamEvent, error) {
	var out []ExamEvent
	for rows.Next() {
		var x ExamEvent
		var audit []byte
		if err := rows.Scan(&x.ID, &x.SessionID, &x.AttemptID, &x.BrowserSessionID, &x.Type, &x.Severity, &x.Details, &x.OccurredAt, &audit); err != nil {
			return nil, err
		}
		if len(audit) > 0 {
			if err := json.Unmarshal(audit, &x.Audit); err != nil {
				return nil, err
			}
		}
		out = append(out, x)
	}
	return out, rows.Err()
}
