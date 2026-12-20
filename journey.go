package byodserver

import (
	"context"
	"database/sql"
	"encoding/hex"
	"log/slog"
	"net/http"
	"net/url"
	"time"
)

// The client supplies only opaque correlation hints. Identity comes from the
// authenticated account. A session must also belong to that account.
type journey struct {
	user, installation, visit string
	session, exam, attempt    string
}

func correlationID(kind, value string) string {
	if value == "" {
		return ""
	}
	return hex.EncodeToString(digestToken("byod/timeline/v1/" + kind + "/" + value)[:16])
}

func journeyHints(r *http.Request) journey {
	hint := func(name string) string {
		value := r.Header.Get("X-BYOD-" + name)
		if !diagnosticID.MatchString(value) {
			return ""
		}
		return correlationID(name, value)
	}
	return journey{installation: hint("Installation"), visit: hint("Visit")}
}

func (d *diagnosticSink) resolveJourney(ctx context.Context, e *diagnostic) {
	j := &e.link
	if !d.traceEnabled("timeline") || !d.allUsers || d.store == nil || (e.trace == nil && e.setupTrace == "") {
		*j = journey{}
		return
	}
	if j.session == "" || j.user == "" {
		return
	}
	// A crash on a previous run does not belong to the current attempt.
	if e.Reason == "previous_crash" {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	var exam, attempt string
	err := d.store.db.QueryRowContext(ctx, `SELECT s.exam_id,s.attempt_id FROM byod_sessions s
        JOIN byod_users u ON u.subject=s.subject AND u.id=$1
        WHERE s.id=$2 AND u.enabled AND (NOT $3 OR EXISTS (
          SELECT 1 FROM byod_exam_completions c WHERE c.session_id=s.id AND c.exam_id=s.exam_id AND c.subject=u.subject
        ))`, j.user, j.session, e.Stage == "complete" && e.Reason == "completed").Scan(&exam, &attempt)
	if err == nil {
		j.exam, j.attempt = exam, correlationID("attempt", attempt)
	} else {
		// A stale browser tab may be presenting an attempt for another login.
		*j = journey{}
	}
}

// Use only server-derived pseudonyms in Sentry. No raw account, visit,
// installation, login cookie, session ID or OIDC subject leaves the service.
func (e diagnostic) annotate(payload map[string]any) map[string]any {
	tags := payload["tags"].(map[string]string)
	e.device.annotate(payload, tags)
	if id := correlationID("user", e.link.user); id != "" {
		payload["user"] = map[string]string{"id": id}
		tags["user.id"] = id
	}
	for key, value := range map[string]string{"installation_id": e.link.installation, "exam.id": e.link.exam, "attempt.id": e.link.attempt} {
		if value != "" {
			tags[key] = value
		}
	}
	return payload
}

func (d *diagnosticSink) recordTrace(ctx context.Context, e diagnostic, end time.Time) {
	j := e.link
	if d.store == nil || !d.traceEnabled("timeline") || (j.user == "" && j.installation == "" && j.visit == "") {
		return
	}
	trace, op, ms := e.setupTrace, "installer.install", e.timings
	if e.trace != nil {
		trace, op, ms, end = e.trace.id, e.trace.plan.op, e.Times, e.trace.end
	}
	total := 0
	for _, n := range ms {
		total += n
	}
	if op == "xhttp.connect" && len(ms) == 3 {
		total = ms[2]
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	_, err := d.store.db.ExecContext(ctx, `INSERT INTO byod_trace_links
        (trace_id,user_id,installation_id,visit,exam_id,attempt_id,operation,result,duration_ms,occurred_at)
        VALUES($1,NULLIF($2,''),$3,$4,$5,$6,$7,$8,$9,$10)
        ON CONFLICT (trace_id) DO NOTHING`, trace, j.user, j.installation, j.visit, j.exam, j.attempt, op, e.Reason, total, end)
	if err != nil {
		slog.Warn("trace_link_write_failed")
		return
	}
	// The single delivery worker bounds the lifetime of the local index.
	if time.Since(d.lastPurge) > time.Hour {
		d.lastPurge = time.Now()
		if _, err = d.store.db.ExecContext(ctx, `DELETE FROM byod_trace_links WHERE occurred_at<now()-interval '30 days'`); err != nil {
			slog.Warn("trace_link_cleanup_failed")
		}
	}
}

type timelineItem struct {
	At           time.Time `json:"at"`
	Operation    string    `json:"operation"`
	Result       string    `json:"result,omitempty"`
	Duration     *int      `json:"duration_ms,omitempty"`
	Trace        string    `json:"trace_id,omitempty"`
	Installation string    `json:"installation_id,omitempty"`
	Exam         string    `json:"exam_id,omitempty"`
	Name         string    `json:"exam_name,omitempty"`
	Attempt      string    `json:"attempt_id,omitempty"`
	Session      string    `json:"session_id,omitempty"`
}

// A shared installation links only its installer. Startup is attributed
// through a short-lived, per-tab visit, never by time, IP or machine alone.
func (s *PostgresStore) timeline(ctx context.Context, user string, offset int) ([]timelineItem, error) {
	rows, err := s.db.QueryContext(ctx, `
WITH mine AS (
 SELECT * FROM byod_trace_links WHERE user_id=$1 AND occurred_at>=now()-interval '30 days'
), linked AS (
 SELECT * FROM mine
 UNION ALL
 SELECT t.* FROM byod_trace_links t WHERE t.user_id IS NULL
   AND t.occurred_at>=now()-interval '30 days' AND (
    (t.operation='installer.install' AND t.installation_id<>'' AND t.installation_id IN (SELECT installation_id FROM mine))
    OR (t.operation IN ('browser.startup','browser.entry') AND t.visit<>'' AND EXISTS (
      SELECT 1 FROM mine m WHERE m.visit=t.visit AND m.installation_id=t.installation_id
      AND NOT EXISTS (SELECT 1 FROM byod_trace_links other WHERE other.visit=t.visit AND other.user_id<>$1)
      AND m.occurred_at BETWEEN t.occurred_at-interval '10 seconds' AND t.occurred_at+interval '15 minutes')))
), items AS (
 SELECT occurred_at,operation,result,duration_ms,trace_id,installation_id,exam_id,attempt_id,'' AS session_id,trace_id AS key
 FROM linked
 UNION ALL
 SELECT v.occurred_at,v.type,COALESCE(v.audit->>'outcome',v.audit->>'reason',''),NULL,'','',s.exam_id,s.attempt_id,s.id,v.id
 FROM byod_sessions s JOIN byod_events v ON v.session_id=s.id JOIN byod_users u ON u.subject=s.subject
 WHERE u.id=$1 AND v.occurred_at>=now()-interval '30 days'
 AND v.type IN ('attempt_created','authentication_succeeded','exam_started','exam_entered','page_navigation','page_redirect','window_blur','window_focus','window_visibility','fullscreen_entered','fullscreen_exited','exam_left','exam_completed','exam_ended','session_expired','exam_completed_elsewhere')
)
SELECT i.occurred_at,i.operation,i.result,i.duration_ms,i.trace_id,i.installation_id,i.exam_id,COALESCE(e.name,''),i.attempt_id,i.session_id
FROM items i LEFT JOIN byod_exams e ON e.exam_id=i.exam_id
ORDER BY i.occurred_at DESC,i.key DESC LIMIT 101 OFFSET $2`, user, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []timelineItem{}
	for rows.Next() {
		var x timelineItem
		if err := rows.Scan(&x.At, &x.Operation, &x.Result, &x.Duration, &x.Trace, &x.Installation, &x.Exam, &x.Name, &x.Attempt, &x.Session); err != nil {
			return nil, err
		}
		if x.Session != "" {
			x.Attempt = correlationID("attempt", x.Attempt)
		}
		list = append(list, x)
	}
	return list, rows.Err()
}

func (s *Service) userDiagnostics(w http.ResponseWriter, r *http.Request, actor User, uid, view string) {
	if !actor.PlatformAdmin {
		w.WriteHeader(403)
		return
	}
	if r.Method != http.MethodGet {
		w.WriteHeader(405)
		return
	}
	u, err := s.ExamStore.GetUser(r.Context(), uid)
	if err == sql.ErrNoRows || err == nil && u.Issuer != s.identityIssuer() {
		w.WriteHeader(404)
		return
	}
	if err != nil {
		s.userError(w, err)
		return
	}
	// Only include traces explicitly attributed to the authenticated account.
	// A shared installation may also be used by other students.
	sentryUser := correlationID("user", u.ID)
	if view == "sentry" {
		const explore = "https://sentry.nj.cs.ac.cn:10062/organizations/sentry/explore/traces/"
		filters := url.Values{
			"project":     {"2"},
			"statsPeriod": {"30d"},
			"mode":        {"samples"},
			"table":       {"trace"},
			"query":       {"user.id:" + sentryUser},
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		http.Redirect(w, r, explore+"?"+filters.Encode(), http.StatusFound)
		return
	}
	page := r.URL.Query()
	page.Set("page_size", "100")
	page.Del("offset")
	page.Del("limit")
	events, err := s.ExamStore.timeline(r.Context(), uid, parseUserPagination(page).Offset)
	if err != nil {
		s.userError(w, err)
		return
	}
	more := len(events) > 100
	if more {
		events = events[:100]
	}
	s.writeJSON(w, 200, map[string]any{"events": events, "has_more": more, "sentry_user": sentryUser})
}
