package byodserver

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"net/mail"
	"strings"
	"time"
)

const userSchema = `
CREATE TABLE IF NOT EXISTS byod_users(
 id TEXT PRIMARY KEY, issuer TEXT NOT NULL, subject TEXT,
 email TEXT, display_name TEXT NOT NULL DEFAULT '', nickname TEXT NOT NULL DEFAULT '', picture TEXT NOT NULL DEFAULT '',
 role TEXT NOT NULL DEFAULT 'student' CHECK(role IN ('student','admin')),
 platform_admin BOOLEAN NOT NULL DEFAULT false,
 enabled BOOLEAN NOT NULL DEFAULT true, created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 last_login_at TIMESTAMPTZ, UNIQUE(issuer,subject), UNIQUE(issuer,email));
CREATE TABLE IF NOT EXISTS byod_exam_participants(
 exam_id TEXT NOT NULL REFERENCES byod_exams(exam_id) ON DELETE CASCADE,
 user_id TEXT NOT NULL REFERENCES byod_users(id), enabled BOOLEAN NOT NULL DEFAULT true,
 PRIMARY KEY(exam_id,user_id));
CREATE TABLE IF NOT EXISTS byod_exam_admins(
 exam_id TEXT NOT NULL REFERENCES byod_exams(exam_id) ON DELETE CASCADE,
 user_id TEXT NOT NULL REFERENCES byod_users(id) ON DELETE CASCADE,
 enabled BOOLEAN NOT NULL DEFAULT true,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(exam_id,user_id));
CREATE TABLE IF NOT EXISTS byod_user_sessions(
 token_hash BYTEA PRIMARY KEY, user_id TEXT NOT NULL REFERENCES byod_users(id), expires_at TIMESTAMPTZ NOT NULL);
CREATE TABLE IF NOT EXISTS byod_trace_links(
 trace_id TEXT PRIMARY KEY, user_id TEXT REFERENCES byod_users(id) ON DELETE CASCADE,
 installation_id TEXT NOT NULL, visit TEXT NOT NULL, exam_id TEXT NOT NULL, attempt_id TEXT NOT NULL,
 operation TEXT NOT NULL, result TEXT NOT NULL, duration_ms INTEGER NOT NULL, occurred_at TIMESTAMPTZ NOT NULL);
CREATE INDEX IF NOT EXISTS byod_trace_user_idx ON byod_trace_links(user_id,occurred_at DESC);
CREATE INDEX IF NOT EXISTS byod_trace_time_idx ON byod_trace_links(occurred_at);
CREATE INDEX IF NOT EXISTS byod_trace_install_idx ON byod_trace_links(installation_id) WHERE user_id IS NULL;
CREATE INDEX IF NOT EXISTS byod_trace_visit_idx ON byod_trace_links(visit) WHERE visit<>'';
CREATE TABLE IF NOT EXISTS byod_trace_settings(
 singleton BOOLEAN PRIMARY KEY DEFAULT true CHECK(singleton), settings JSONB NOT NULL);
CREATE TABLE IF NOT EXISTS byod_login_states(
 state_hash BYTEA PRIMARY KEY, binding_hash BYTEA NOT NULL, verifier TEXT NOT NULL, nonce TEXT NOT NULL,
 destination TEXT NOT NULL, expires_at TIMESTAMPTZ NOT NULL);
ALTER TABLE byod_login_states ADD COLUMN IF NOT EXISTS trace_started_at TIMESTAMPTZ;
CREATE TABLE IF NOT EXISTS byod_user_audit(
 id BIGSERIAL PRIMARY KEY, actor_id TEXT NOT NULL, user_id TEXT NOT NULL REFERENCES byod_users(id),
 action TEXT NOT NULL, details TEXT NOT NULL DEFAULT '', occurred_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE INDEX IF NOT EXISTS byod_user_audit_time_idx ON byod_user_audit(occurred_at DESC);
ALTER TABLE byod_users ADD COLUMN IF NOT EXISTS platform_admin BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE byod_users ADD COLUMN IF NOT EXISTS nickname TEXT NOT NULL DEFAULT '';
ALTER TABLE byod_users ADD COLUMN IF NOT EXISTS picture TEXT NOT NULL DEFAULT '';
UPDATE byod_users SET platform_admin=true WHERE role='admin' AND NOT platform_admin;
INSERT INTO byod_schema_migrations(version) VALUES(2) ON CONFLICT DO NOTHING;
`

type User struct {
	ID          string  `json:"id"`
	Issuer      string  `json:"issuer"`
	Subject     *string `json:"subject"`
	Email       *string `json:"email"`
	DisplayName string  `json:"display_name"`
	Nickname    string  `json:"nickname"`
	Picture     string  `json:"picture"`
	// Role is retained as a compatibility projection. Authorization uses
	// PlatformAdmin and exam-admin memberships; users may have both.
	Role          string     `json:"role"`
	PlatformAdmin bool       `json:"platform_admin"`
	Enabled       bool       `json:"enabled"`
	CreatedAt     time.Time  `json:"created_at"`
	LastLoginAt   *time.Time `json:"last_login_at"`
}
type Participant struct {
	User      User `json:"user"`
	Enabled   bool `json:"enabled"`
	Completed bool `json:"completed"`
}
type ExamAdmin struct {
	User      User      `json:"user"`
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
}
type UserAudit struct {
	ID         int64     `json:"id"`
	ActorID    string    `json:"actor_id"`
	UserID     string    `json:"user_id"`
	Action     string    `json:"action"`
	Details    string    `json:"details"`
	OccurredAt time.Time `json:"occurred_at"`
}

var ErrIdentityConflict = errors.New("identity_conflict")
var ErrUserDisabled = errors.New("user_disabled")
var ErrLastAdmin = errors.New("last_platform_admin_required")

const userColumns = `id,issuer,subject,email,display_name,nickname,picture,role,platform_admin,enabled,created_at,last_login_at`

type scanner interface{ Scan(...any) error }

func scanUser(row scanner) (u User, err error) {
	err = row.Scan(&u.ID, &u.Issuer, &u.Subject, &u.Email, &u.DisplayName, &u.Nickname, &u.Picture, &u.Role, &u.PlatformAdmin, &u.Enabled, &u.CreatedAt, &u.LastLoginAt)
	if err == nil {
		// Keep the legacy projection useful for older clients, but do not use it
		// as an authorization source.
		if u.PlatformAdmin {
			u.Role = "admin"
		} else {
			u.Role = "student"
		}
	}
	return
}
func normalizeEmail(raw string) (string, error) {
	value := strings.ToLower(strings.TrimSpace(raw))
	addr, err := mail.ParseAddress(value)
	if err != nil || addr.Address != value || len(value) > 254 || !strings.Contains(value, "@") {
		return "", errors.New("invalid_email")
	}
	return value, nil
}
func NormalizeEmailForConfig(raw string) (string, error) { return normalizeEmail(raw) }
func digestToken(token string) []byte                    { sum := sha256.Sum256([]byte(token)); return sum[:] }
func auditUser(ctx context.Context, tx *sql.Tx, actor, id, action, details string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO byod_user_audit(actor_id,user_id,action,details) VALUES($1,$2,$3,$4)`, actor, id, action, details)
	return err
}

// Serializes invitations, identity binding and role changes across replicas.
// In particular two concurrent demotions cannot remove the last administrator.
func lockUsers(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(728401125)`)
	return err
}
func (s *PostgresStore) ResolveIdentity(ctx context.Context, identity OIDCIdentity) (User, error) {
	if identity.Issuer == "" || identity.Subject == "" {
		return User{}, errors.New("invalid_identity")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return User{}, err
	}
	defer tx.Rollback()
	if err = lockUsers(ctx, tx); err != nil {
		return User{}, err
	}
	email := ""
	if identity.EmailVerified {
		email, _ = normalizeEmail(identity.Email)
	}
	u, err := scanUser(tx.QueryRowContext(ctx, `SELECT `+userColumns+` FROM byod_users WHERE issuer=$1 AND subject=$2`, identity.Issuer, identity.Subject))
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return User{}, err
	}
	if errors.Is(err, sql.ErrNoRows) && email != "" {
		u, err = scanUser(tx.QueryRowContext(ctx, `SELECT `+userColumns+` FROM byod_users WHERE issuer=$1 AND email=$2`, identity.Issuer, email))
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return User{}, err
		}
		if err == nil && u.Subject != nil {
			return User{}, ErrIdentityConflict
		}
	}
	if errors.Is(err, sql.ErrNoRows) {
		platformAdmin := email != "" && s.AdminEmails[email]
		u, err = scanUser(tx.QueryRowContext(ctx, `INSERT INTO byod_users(id,issuer,subject,email,display_name,nickname,picture,platform_admin) VALUES($1,$2,$3,NULLIF($4,''),$5,$6,$7,$8) RETURNING `+userColumns, randomToken(18), identity.Issuer, identity.Subject, email, identity.Name, identity.Nickname, identity.Picture, platformAdmin))
		if err != nil {
			return User{}, err
		}
		if err = auditUser(ctx, tx, u.ID, u.ID, "user_registered", ""); err != nil {
			return User{}, err
		}
	} else if u.Subject == nil {
		if !u.Enabled {
			return User{}, ErrUserDisabled
		}
		if _, err = tx.ExecContext(ctx, `UPDATE byod_users SET subject=$2 WHERE id=$1`, u.ID, identity.Subject); err != nil {
			return User{}, err
		}
		if err = auditUser(ctx, tx, u.ID, u.ID, "identity_linked", "verified_email"); err != nil {
			return User{}, err
		}
	}
	if !u.Enabled {
		return User{}, ErrUserDisabled
	}
	// The configured bootstrap address is an independent platform capability;
	// it can coexist with exam-admin memberships and participant status.
	if email != "" && s.AdminEmails[email] && !u.PlatformAdmin {
		if _, err = tx.ExecContext(ctx, `UPDATE byod_users SET platform_admin=true WHERE id=$1`, u.ID); err != nil {
			return User{}, err
		}
		if err = auditUser(ctx, tx, u.ID, u.ID, "platform_admin_bootstrap", "verified_email"); err != nil {
			return User{}, err
		}
	}
	// An existing subject is authoritative. Never merge accounts or move privileges
	// just because an IdP later changes its email claim.
	u, err = scanUser(tx.QueryRowContext(ctx, `UPDATE byod_users SET last_login_at=now(),display_name=CASE WHEN display_name='' THEN $2 ELSE display_name END,nickname=CASE WHEN $3<>'' THEN $3 ELSE nickname END,picture=CASE WHEN $4<>'' THEN $4 ELSE picture END WHERE id=$1 RETURNING `+userColumns, u.ID, identity.Name, identity.Nickname, identity.Picture))
	if err != nil {
		return User{}, err
	}
	// Import old subject-based rosters only after a real login binds the identity.
	_, err = tx.ExecContext(ctx, `INSERT INTO byod_exam_participants(exam_id,user_id,enabled) SELECT exam_id,$1,enabled FROM byod_exam_students WHERE subject=$2 ON CONFLICT DO NOTHING`, u.ID, identity.Subject)
	if err != nil {
		return User{}, err
	}
	if err = auditUser(ctx, tx, u.ID, u.ID, "login", ""); err != nil {
		return User{}, err
	}
	return u, tx.Commit()
}
func (s *PostgresStore) InviteUser(ctx context.Context, issuer, email, name string, platformAdmin bool, actor string) (User, error) {
	email, err := normalizeEmail(email)
	if err != nil {
		return User{}, err
	}
	if issuer == "" || len(name) > 256 {
		return User{}, errors.New("invalid_user")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return User{}, err
	}
	defer tx.Rollback()
	if err = lockUsers(ctx, tx); err != nil {
		return User{}, err
	}
	var exists bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM byod_users WHERE issuer=$1 AND email=$2)`, issuer, email).Scan(&exists); err != nil {
		return User{}, err
	}
	if exists {
		return User{}, errors.New("email_exists")
	}
	u, err := scanUser(tx.QueryRowContext(ctx, `INSERT INTO byod_users(id,issuer,email,display_name,platform_admin) VALUES($1,$2,$3,$4,$5) RETURNING `+userColumns, randomToken(18), issuer, email, name, platformAdmin))
	if err != nil {
		return User{}, err
	}
	if err = auditUser(ctx, tx, actor, u.ID, "user_invited", string(canonicalJSON(map[string]any{"platform_admin": platformAdmin}))); err != nil {
		return User{}, err
	}
	return u, tx.Commit()
}

// User IDs are opaque and case-sensitive. The other fields allow partial matches.
const userDirectoryFilter = `issuer=$1 AND ($2='' OR id=$2 OR
    strpos(lower(coalesce(email,'')||' '||display_name||' '||nickname||' '||coalesce(subject,'')),lower($2))>0)`

func (s *PostgresStore) ListUsers(ctx context.Context, issuer, query string, limit, offset int) ([]User, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+userColumns+` FROM byod_users WHERE `+userDirectoryFilter+` ORDER BY created_at,id LIMIT $3 OFFSET $4`, issuer, query, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	users := []User{}
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		users = append(users, u)
	}
	return users, rows.Err()
}

func (s *PostgresStore) CountUsers(ctx context.Context, issuer, query string) (int, error) {
	var total int
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM byod_users WHERE `+userDirectoryFilter, issuer, query).Scan(&total)
	return total, err
}

func (s *PostgresStore) GetUser(ctx context.Context, id string) (User, error) {
	return scanUser(s.db.QueryRowContext(ctx, `SELECT `+userColumns+` FROM byod_users WHERE id=$1`, id))
}
func (s *PostgresStore) UpdateUser(ctx context.Context, id string, platformAdmin bool, name string, enabled bool, actor string) (User, error) {
	if len(name) > 256 {
		return User{}, errors.New("invalid_user")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return User{}, err
	}
	defer tx.Rollback()
	if err = lockUsers(ctx, tx); err != nil {
		return User{}, err
	}
	old, err := scanUser(tx.QueryRowContext(ctx, `SELECT `+userColumns+` FROM byod_users WHERE id=$1`, id))
	if err != nil {
		return User{}, err
	}
	if old.PlatformAdmin && old.Enabled && old.Subject != nil && (!platformAdmin || !enabled) {
		var others int
		if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM byod_users WHERE issuer=$1 AND platform_admin AND enabled AND subject IS NOT NULL AND id<>$2`, old.Issuer, id).Scan(&others); err != nil {
			return User{}, err
		}
		if others == 0 {
			return User{}, ErrLastAdmin
		}
	}
	u, err := scanUser(tx.QueryRowContext(ctx, `UPDATE byod_users SET platform_admin=$2,display_name=$3,enabled=$4 WHERE id=$1 RETURNING `+userColumns, id, platformAdmin, name, enabled))
	if err != nil {
		return User{}, err
	}
	if !enabled {
		if _, err = tx.ExecContext(ctx, `DELETE FROM byod_user_sessions WHERE user_id=$1`, id); err != nil {
			return User{}, err
		}
	}
	if err = auditUser(ctx, tx, actor, id, "user_updated", string(canonicalJSON(map[string]any{"old_platform_admin": old.PlatformAdmin, "platform_admin": platformAdmin, "old_enabled": old.Enabled, "enabled": enabled, "display_name": name}))); err != nil {
		return User{}, err
	}
	return u, tx.Commit()
}
func (s *PostgresStore) UserAccess(ctx context.Context, issuer, subject, examID string) (bool, error) {
	key, err := s.resolveExamID(ctx, examID)
	if err != nil {
		return false, err
	}
	var allowed bool
	err = s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM byod_users u JOIN byod_exam_participants p ON p.user_id=u.id WHERE u.issuer=$1 AND u.subject=$2 AND u.enabled AND p.exam_id=$3 AND p.enabled)`, issuer, subject, key).Scan(&allowed)
	return allowed, err
}
func (s *PostgresStore) SetParticipant(ctx context.Context, exam, id string, enabled bool, actor string) error {
	key, err := s.resolveExamID(ctx, exam)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `INSERT INTO byod_exam_participants(exam_id,user_id,enabled) VALUES($1,$2,$3) ON CONFLICT(exam_id,user_id) DO UPDATE SET enabled=EXCLUDED.enabled`, key, id, enabled); err != nil {
		return err
	}
	if err = auditUser(ctx, tx, actor, id, "exam_access_updated", string(canonicalJSON(map[string]any{"exam_id": exam, "enabled": enabled}))); err != nil {
		return err
	}
	return tx.Commit()
}
func (s *PostgresStore) RemoveParticipant(ctx context.Context, exam, id, actor string) error {
	key, err := s.resolveExamID(ctx, exam)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `DELETE FROM byod_exam_participants WHERE exam_id=$1 AND user_id=$2`, key, id); err != nil {
		return err
	}
	// Remove legacy eligibility too, so the next login cannot re-import it.
	if _, err = tx.ExecContext(ctx, `DELETE FROM byod_exam_students WHERE exam_id=$1 AND subject=(SELECT subject FROM byod_users WHERE id=$2)`, key, id); err != nil {
		return err
	}
	if err = auditUser(ctx, tx, actor, id, "exam_access_removed", exam); err != nil {
		return err
	}
	return tx.Commit()
}

// ResetExamCompletion removes the one-time completion claim for one assigned
// user. It deliberately does not reopen an old session: the student must
// create a fresh session on the next entry, while the old attempt and its
// audit trail remain intact. The exam row is locked so this cannot race a
// simultaneous completion transaction.
func (s *PostgresStore) ResetExamCompletion(ctx context.Context, exam, userID, actor string) (bool, string, error) {
	key, err := s.resolveExamID(ctx, exam)
	if err != nil {
		return false, "", err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, "", err
	}
	defer tx.Rollback()
	var locked string
	if err = tx.QueryRowContext(ctx, `SELECT id::text FROM byod_exams WHERE id=$1::uuid FOR UPDATE`, key).Scan(&locked); err != nil {
		return false, "", err
	}
	var subject string
	if err = tx.QueryRowContext(ctx, `SELECT subject FROM byod_users WHERE id=$1 AND subject IS NOT NULL`, userID).Scan(&subject); err != nil {
		return false, "", err
	}
	var completedSession string
	err = tx.QueryRowContext(ctx, `DELETE FROM byod_exam_completions WHERE exam_id=$1 AND subject=$2 RETURNING session_id`, key, subject).Scan(&completedSession)
	if errors.Is(err, sql.ErrNoRows) {
		if err = tx.Commit(); err != nil {
			return false, subject, err
		}
		return false, subject, nil
	}
	if err != nil {
		return false, subject, err
	}
	details := string(canonicalJSON(map[string]any{
		"exam_id": exam, "user_id": userID, "completion_session_id": completedSession,
	}))
	if err = auditUser(ctx, tx, actor, userID, "exam_completion_reset", details); err != nil {
		return false, subject, err
	}
	// Keep the reset visible on the original attempt's timeline without
	// changing its terminal state.
	_, _ = tx.ExecContext(ctx, `INSERT INTO byod_events(id,session_id,type,severity,details,occurred_at) SELECT $1,id,'exam_completion_reset','warning',$2,now() FROM byod_sessions WHERE id=$3`, randomToken(12), details, completedSession)
	if err = tx.Commit(); err != nil {
		return false, subject, err
	}
	return true, subject, nil
}

func (s *PostgresStore) ListParticipants(ctx context.Context, exam string) ([]Participant, error) {
	key, err := s.resolveExamID(ctx, exam)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT u.id,u.issuer,u.subject,u.email,u.display_name,u.nickname,u.picture,u.role,u.platform_admin,u.enabled,u.created_at,u.last_login_at,p.enabled,EXISTS(SELECT 1 FROM byod_exam_completions c WHERE c.exam_id=p.exam_id AND c.subject=u.subject) FROM byod_exam_participants p JOIN byod_users u ON u.id=p.user_id WHERE p.exam_id=$1 ORDER BY COALESCE(NULLIF(u.nickname,''),NULLIF(u.display_name,''),u.id),u.id`, key)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []Participant{}
	for rows.Next() {
		var p Participant
		u := &p.User
		if err = rows.Scan(&u.ID, &u.Issuer, &u.Subject, &u.Email, &u.DisplayName, &u.Nickname, &u.Picture, &u.Role, &u.PlatformAdmin, &u.Enabled, &u.CreatedAt, &u.LastLoginAt, &p.Enabled, &p.Completed); err != nil {
			return nil, err
		}
		if u.PlatformAdmin {
			u.Role = "admin"
		} else {
			u.Role = "student"
		}
		result = append(result, p)
	}
	return result, rows.Err()
}

func (s *PostgresStore) ListExamAdmins(ctx context.Context, exam string) ([]ExamAdmin, error) {
	key, err := s.resolveExamID(ctx, exam)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT u.id,u.issuer,u.subject,u.email,u.display_name,u.nickname,u.picture,u.role,u.platform_admin,u.enabled,u.created_at,u.last_login_at,a.enabled,a.created_at FROM byod_exam_admins a JOIN byod_users u ON u.id=a.user_id WHERE a.exam_id=$1 ORDER BY COALESCE(NULLIF(u.nickname,''),NULLIF(u.display_name,''),u.id),u.id`, key)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []ExamAdmin{}
	for rows.Next() {
		var a ExamAdmin
		u := &a.User
		if err = rows.Scan(&u.ID, &u.Issuer, &u.Subject, &u.Email, &u.DisplayName, &u.Nickname, &u.Picture, &u.Role, &u.PlatformAdmin, &u.Enabled, &u.CreatedAt, &u.LastLoginAt, &a.Enabled, &a.CreatedAt); err != nil {
			return nil, err
		}
		if u.PlatformAdmin {
			u.Role = "admin"
		} else {
			u.Role = "student"
		}
		result = append(result, a)
	}
	return result, rows.Err()
}

func (s *PostgresStore) IsExamAdmin(ctx context.Context, exam, userID string) (bool, error) {
	key, err := s.resolveExamID(ctx, exam)
	if err != nil {
		return false, err
	}
	var allowed bool
	err = s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM byod_exam_admins WHERE exam_id=$1 AND user_id=$2 AND enabled)`, key, userID).Scan(&allowed)
	return allowed, err
}

func (s *PostgresStore) HasExamAdmin(ctx context.Context, userID string) (bool, error) {
	var allowed bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM byod_exam_admins WHERE user_id=$1 AND enabled)`, userID).Scan(&allowed)
	return allowed, err
}

func (s *PostgresStore) CanManageExam(ctx context.Context, exam, userID string) (bool, error) {
	key, err := s.resolveExamID(ctx, exam)
	if err != nil {
		return false, err
	}
	var allowed bool
	err = s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM byod_users u WHERE u.id=$2 AND u.enabled AND (u.platform_admin OR EXISTS(SELECT 1 FROM byod_exam_admins a WHERE a.exam_id=$1 AND a.user_id=u.id AND a.enabled)))`, key, userID).Scan(&allowed)
	return allowed, err
}

func (s *PostgresStore) CanManageSession(ctx context.Context, sessionID, userID string) (bool, error) {
	var allowed bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM byod_sessions s JOIN byod_users u ON u.id=$2 WHERE s.id=$1 AND u.enabled AND (u.platform_admin OR EXISTS(SELECT 1 FROM byod_exam_admins a WHERE a.exam_id=s.exam_id AND a.user_id=u.id AND a.enabled)))`, sessionID, userID).Scan(&allowed)
	return allowed, err
}

func (s *PostgresStore) ListExamsForUser(ctx context.Context, userID string) ([]StoredExam, error) {
	if err := s.advanceExamStates(ctx); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT e.id::text,e.name,e.hashtag,btrim(e.exam_code),e.base_url,e.state,e.starts_at,e.ends_at,e.policy_json,e.updated_at::text FROM byod_exams e WHERE EXISTS(SELECT 1 FROM byod_users u WHERE u.id=$1 AND u.platform_admin) OR EXISTS(SELECT 1 FROM byod_exam_admins a WHERE a.exam_id=e.exam_id AND a.user_id=$1 AND a.enabled) ORDER BY e.name,e.hashtag`, userID)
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

func (s *PostgresStore) ListAvailableExamsForUser(ctx context.Context, userID string) ([]AvailableExam, error) {
	if err := s.advanceExamStates(ctx); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT e.id::text,e.name,e.hashtag,e.base_url,e.state,e.starts_at,e.ends_at,EXISTS(SELECT 1 FROM byod_exam_completions c WHERE c.exam_id=e.exam_id AND c.subject=COALESCE(u.subject,'')) FROM byod_exam_participants p JOIN byod_users u ON u.id=p.user_id JOIN byod_exams e ON e.exam_id=p.exam_id WHERE p.user_id=$1 AND p.enabled AND u.enabled ORDER BY COALESCE(e.starts_at,e.updated_at),e.name,e.hashtag`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	// The student shell expects a JSON array even without assignments.
	out := make([]AvailableExam, 0)
	for rows.Next() {
		var exam AvailableExam
		if err := rows.Scan(&exam.ID, &exam.Name, &exam.Hashtag, &exam.BaseURL, &exam.State, &exam.StartsAt, &exam.EndsAt, &exam.Completed); err != nil {
			return nil, err
		}
		out = append(out, exam)
	}
	return out, rows.Err()
}

func (s *PostgresStore) SetExamAdmin(ctx context.Context, exam, userID string, enabled bool, actor string) error {
	key, err := s.resolveExamID(ctx, exam)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `INSERT INTO byod_exam_admins(exam_id,user_id,enabled) VALUES($1,$2,$3) ON CONFLICT(exam_id,user_id) DO UPDATE SET enabled=EXCLUDED.enabled`, key, userID, enabled); err != nil {
		return err
	}
	if err = auditUser(ctx, tx, actor, userID, "exam_admin_updated", string(canonicalJSON(map[string]any{"exam_id": exam, "enabled": enabled}))); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *PostgresStore) RemoveExamAdmin(ctx context.Context, exam, userID, actor string) error {
	key, err := s.resolveExamID(ctx, exam)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `DELETE FROM byod_exam_admins WHERE exam_id=$1 AND user_id=$2`, key, userID); err != nil {
		return err
	}
	if err = auditUser(ctx, tx, actor, userID, "exam_admin_removed", exam); err != nil {
		return err
	}
	return tx.Commit()
}
func (s *PostgresStore) UserAudit(ctx context.Context, limit int) ([]UserAudit, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,actor_id,user_id,action,details,occurred_at FROM byod_user_audit ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []UserAudit{}
	for rows.Next() {
		var e UserAudit
		if err = rows.Scan(&e.ID, &e.ActorID, &e.UserID, &e.Action, &e.Details, &e.OccurredAt); err != nil {
			return nil, err
		}
		result = append(result, e)
	}
	return result, rows.Err()
}
