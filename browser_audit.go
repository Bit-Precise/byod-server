package byodserver

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"time"
)

// BrowserAuditEvent is client-observed evidence, not a policy violation or a
// heartbeat. OccurredAt on the containing event is the server receipt time;
// ObservedAtMS is explicitly the (possibly inaccurate) client clock.
type BrowserAuditEvent struct {
	ClientEventID string `json:"client_event_id"`
	Type          string `json:"type"`
	ObservedAtMS  int64  `json:"observed_at_ms"`
	URL           string `json:"url,omitempty"`
	RedirectURL   string `json:"redirect_url,omitempty"`
	NavigationID  string `json:"navigation_id,omitempty"`
	Route         string `json:"route,omitempty"`
	RouteReason   string `json:"route_reason,omitempty"`
	Outcome       string `json:"outcome,omitempty"`
	Reason        string `json:"reason,omitempty"`
	NetError      int    `json:"net_error,omitempty"`
	HTTPStatus    int    `json:"http_status,omitempty"`
}

var auditUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
var auditNavigationID = regexp.MustCompile(`^[0-9]{1,24}$`)

func oneOf(value string, choices ...string) bool {
	for _, choice := range choices {
		if value == choice {
			return true
		}
	}
	return false
}

func sanitizeAuditURL(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	if len(raw) > 8192 {
		return "", fmt.Errorf("URL too long")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.Hostname() == "" || !oneOf(u.Scheme, "https", "http") {
		return "", fmt.Errorf("invalid audit URL")
	}
	// Do not persist SSO codes, tokens, fragments, or basic-auth credentials.
	u.User, u.RawQuery, u.Fragment, u.RawFragment, u.ForceQuery = nil, "", "", "", false
	if len(u.String()) > 4096 {
		u.Path, u.RawPath = "/", ""
	}
	return u.String(), nil
}

func validateBrowserAudit(event *BrowserAuditEvent) error {
	if !auditUUID.MatchString(event.ClientEventID) || event.ObservedAtMS <= 0 || event.ObservedAtMS > 253402300799999 {
		return fmt.Errorf("invalid event identity or timestamp")
	}
	var err error
	if event.URL, err = sanitizeAuditURL(event.URL); err != nil {
		return err
	}
	if event.RedirectURL, err = sanitizeAuditURL(event.RedirectURL); err != nil {
		return err
	}
	if event.NetError > 0 || event.NetError < -10000 || event.HTTPStatus < 0 || event.HTTPStatus > 599 {
		return fmt.Errorf("invalid response status")
	}
	if oneOf(event.Type, "page_navigation", "page_redirect") {
		if !auditNavigationID.MatchString(event.NavigationID) || event.Reason != "" ||
			!oneOf(event.Route, "tunnel", "direct", "proxy", "none", "unknown") ||
			!oneOf(event.RouteReason, "network", "cache", "same_document", "back_forward_cache", "service_worker", "not_connected", "non_http", "unknown") ||
			!oneOf(event.Outcome, "committed", "failed", "cancelled", "redirect") {
			return fmt.Errorf("invalid navigation event")
		}
		if (event.RouteReason == "network" && !oneOf(event.Route, "tunnel", "direct", "proxy", "unknown")) ||
			(oneOf(event.RouteReason, "cache", "same_document", "back_forward_cache", "non_http") && event.Route != "none") ||
			(event.Type == "page_redirect" && (event.Outcome != "redirect" || event.RedirectURL == "")) ||
			(event.Type == "page_navigation" && event.Outcome == "redirect") {
			return fmt.Errorf("inconsistent navigation event")
		}
	} else if oneOf(event.Type, "exam_entered", "exam_left") {
		if event.NavigationID != "" || event.Route != "" || event.RouteReason != "" || event.Outcome != "" || event.RedirectURL != "" || event.NetError != 0 || event.HTTPStatus != 0 ||
			!oneOf(event.Reason, "started", "background", "tab_closed", "renderer_gone", "expired", "control_page", "policy_cleared", "session_replaced") ||
			(event.Type == "exam_entered" && event.Reason != "started") || (event.Type == "exam_left" && event.Reason == "started") {
			return fmt.Errorf("invalid lifecycle event")
		}
	} else if oneOf(event.Type, "window_blur", "window_focus", "window_visibility", "fullscreen_entered", "fullscreen_exited") {
		if event.NavigationID != "" || event.Route != "" || event.RouteReason != "" || event.Outcome != "" || event.RedirectURL != "" || event.NetError != 0 || event.HTTPStatus != 0 {
			return fmt.Errorf("invalid window state event")
		}
		validReason := (event.Type == "window_blur" && event.Reason == "deactivated") ||
			(event.Type == "window_focus" && event.Reason == "activated") ||
			(event.Type == "window_visibility" && oneOf(event.Reason, "occluded", "hidden", "visible")) ||
			(event.Type == "fullscreen_entered" && event.Reason == "entered") ||
			(event.Type == "fullscreen_exited" && event.Reason == "exited")
		if !validReason {
			return fmt.Errorf("invalid window state reason")
		}
	} else {
		return fmt.Errorf("unsupported event type")
	}
	return nil
}

func (s *Service) reportBrowserEvents(w http.ResponseWriter, r *http.Request, session *Session) {
	var input struct {
		Events []BrowserAuditEvent `json:"events"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || len(input.Events) == 0 || len(input.Events) > 32 {
		s.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_audit_batch"})
		return
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		s.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_audit_batch"})
		return
	}
	for i := range input.Events {
		if err := validateBrowserAudit(&input.Events[i]); err != nil {
			s.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_audit_event"})
			return
		}
	}
	now := time.Now()
	s.mu.Lock()
	// Accept delayed final events after suspension/expiry without touching the
	// session, granting a ticket, reviving liveness, or submitting the exam.
	if session.Subject == "" || !oneOf(session.State, "active", "suspended", "ended") ||
		(session.State == "ended" && now.Unix()-session.LastSeenAt > 86400) {
		s.mu.Unlock()
		s.writeJSON(w, http.StatusConflict, map[string]string{"error": "audit_session_not_started"})
		return
	}
	if now.Unix()-session.auditWindow >= 60 {
		session.auditWindow, session.auditCount = now.Unix(), 0
	}
	if session.auditCount+len(input.Events) > 600 {
		s.mu.Unlock()
		w.Header().Set("Retry-After", "60")
		s.writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "audit_rate_limit"})
		return
	}
	session.auditCount += len(input.Events)
	events := make([]ExamEvent, 0, len(input.Events))
	for i := range input.Events {
		audit := &input.Events[i]
		id := sha256.Sum256([]byte(session.ID + "\x00" + audit.ClientEventID))
		events = append(events, ExamEvent{ID: "audit_" + hex.EncodeToString(id[:]), SessionID: session.ID,
			AttemptID: session.AttemptID, BrowserSessionID: session.BrowserSessionID,
			Type: audit.Type, Severity: "info", OccurredAt: now.Unix(), Audit: audit})
	}
	s.mu.Unlock()
	if s.ExamStore != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		if err := s.ExamStore.SaveBrowserEvents(ctx, events); err != nil {
			s.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "audit_store_unavailable"})
			return
		}
	} else {
		s.mu.Lock()
		known := make(map[string]bool)
		for _, event := range s.events[session.ID] {
			known[event.ID] = true
		}
		for _, event := range events {
			if !known[event.ID] {
				s.events[session.ID] = append(s.events[session.ID], event)
				known[event.ID] = true
			}
		}
		s.mu.Unlock()
	}
	s.writeJSON(w, http.StatusOK, map[string]int{"accepted": len(input.Events)})
}

// Atomic insertion and deterministic IDs make retry safe across process
// restarts and replica changes. Never call SaveSession from this code path.
func (s *PostgresStore) SaveBrowserEvents(ctx context.Context, events []ExamEvent) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, event := range events {
		data, err := json.Marshal(event.Audit)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO byod_events(id,session_id,attempt_id,browser_session_id,type,severity,occurred_at,audit) VALUES($1,$2,$3,$4,$5,$6,to_timestamp($7),$8) ON CONFLICT(id) DO NOTHING`, event.ID, event.SessionID, event.AttemptID, event.BrowserSessionID, event.Type, event.Severity, event.OccurredAt, string(data))
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}
