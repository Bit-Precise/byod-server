package byodserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const diagnosticPath = "/v1/browser/diagnostics"

// Everything below is a closed vocabulary. In particular there is no generic
// message, request, exception, user, URL, stack trace or arbitrary tag map.
type diagnosticStep struct {
	Stage   string `json:"stage"`
	Result  string `json:"result"`
	Elapsed int    `json:"elapsed_ms"`
}

type diagnostic struct {
	// The control plane generates all correlation IDs and timestamps.
	link       journey
	device     *windowsDevice
	setupTrace string
	trace      *browserTrace
	Times      []int `json:"timings_ms,omitempty"`
	Age        int   `json:"age_seconds,omitempty"`
	timings    []int
	received   time.Time
	Schema     int              `json:"schema"`
	ID         string           `json:"event_id"`
	Component  string           `json:"component"`
	Stage      string           `json:"stage"`
	Reason     string           `json:"reason"`
	Version    string           `json:"browser_version,omitempty"`
	Build      string           `json:"build,omitempty"`
	Status     int              `json:"http_status,omitempty"`
	NetError   int              `json:"net_error,omitempty"`
	Duration   string           `json:"duration_bucket,omitempty"`
	Route      string           `json:"actual_route,omitempty"`
	Expected   string           `json:"expected_route,omitempty"`
	Exception  string           `json:"exception_type,omitempty"`
	Line       int              `json:"line,omitempty"`
	Column     int              `json:"column,omitempty"`
	Ref        string           `json:"diagnostic_ref,omitempty"`
	Steps      []diagnosticStep `json:"steps,omitempty"`
}

var (
	pilotUserID    = regexp.MustCompile("^[A-Za-z0-9_-]{24}$")
	diagnosticID   = regexp.MustCompile("^[0-9a-f]{32}$")
	browserVersion = regexp.MustCompile("^[0-9]{2,3}[.][0-9]{1,3}[.][0-9]{1,6}[.][0-9]{1,5}$")
	buildID        = regexp.MustCompile("^[0-9a-f]{12}$")
	relayKey       = regexp.MustCompile("^[0-9a-f]{32}$")
)

func diagnosticEnum(value, words string) bool {
	return value != "" && !strings.Contains(value, " ") && strings.Contains(" "+words+" ", " "+value+" ")
}

const uiStages = "account_lookup exam_list session_create config session_restore start ticket heartbeat complete bridge script"
const nativeStages = "policy fullscreen navigation renderer audit startup"
const transportStages = "xhttp_download xhttp_first_packet xhttp_upload vless_response"

func (e diagnostic) valid(native bool) bool {
	if !e.validTrace() || e.Schema != 1 || !diagnosticID.MatchString(e.ID) || len(e.Steps) > 12 ||
		(e.Ref != "" && !diagnosticID.MatchString(e.Ref)) ||
		(e.Version != "" && !browserVersion.MatchString(e.Version)) ||
		(e.Build != "" && !buildID.MatchString(e.Build)) ||
		(e.Status != 0 && (e.Status < 100 || e.Status > 599)) || e.NetError > 0 || e.NetError < -999 ||
		(e.Duration != "" && !diagnosticEnum(e.Duration, "lt_1s 1s_3s 3s_10s 10s_30s ge_30s")) ||
		(e.Route != "" && !diagnosticEnum(e.Route, "tunnel direct proxy none unknown")) ||
		(e.Expected != "" && !diagnosticEnum(e.Expected, "tunnel direct unknown")) ||
		(e.Exception != "" && !diagnosticEnum(e.Exception, "Error TypeError RangeError ReferenceError SyntaxError Other")) ||
		e.Line < 0 || e.Line > 100000 || e.Column < 0 || e.Column > 100000 {
		return false
	}
	prev := -1
	for _, b := range e.Steps {
		if !diagnosticEnum(b.Stage, uiStages+" "+nativeStages+" "+transportStages+" bridge_ready policy_queued policy_sent policy_accepted policy_forwarded open_exam") ||
			!diagnosticEnum(b.Result, "ok failed empty waiting expired denied recovered queued") ||
			b.Elapsed < prev || b.Elapsed < 0 || b.Elapsed > 86400000 {
			return false
		}
		prev = b.Elapsed
	}
	if e.Reason == "completed" {
		if e.Status != 0 || e.NetError != 0 || e.Exception != "" || e.Ref != "" {
			return false
		}
		return (native && e.Component == "network" && e.Stage == "vless_response") ||
			(!native && e.Component == "exam_ui" && diagnosticEnum(e.Stage, "exam_list session_create start complete"))
	}
	switch e.Component {
	case "exam_ui":
		return !native && diagnosticEnum(e.Stage, uiStages) && diagnosticEnum(e.Reason, "network http_5xx unexpected_http invalid_json invalid_response invalid_config invalid_ticket unavailable timeout outcome_unknown exception unhandled_rejection")
	case "browser":
		return native && diagnosticEnum(e.Stage, nativeStages) && diagnosticEnum(e.Reason, "invalid_config invalid_tunnel_hosts invalid_origins invalid_audit fullscreen_failed lock_failed http_5xx network restore_loop crash oom delivery_failed previous_crash")
	case "network":
		return native && diagnosticEnum(e.Stage, transportStages) && diagnosticEnum(e.Reason, "network timeout http_error early_close invalid_response")
	}
	return false
}

func (e diagnostic) class() string {
	switch {
	case e.NetError == -105:
		return "dns"
	case e.NetError == -7 || e.NetError == -118:
		return "timeout"
	case e.NetError == -107 || (e.NetError <= -200 && e.NetError > -300):
		return "tls"
	case e.NetError != 0:
		return "transport"
	case e.Status >= 400:
		return strconv.Itoa(e.Status)
	case e.Exception != "":
		return e.Exception
	default:
		return "other"
	}
}

// Construct a fresh Sentry envelope. Never proxy headers, cookies or the
// incoming JSON. The reference for internal logs must not cross this boundary.
func (e diagnostic) envelope(now time.Time, uiRelease string, allUsers bool) []byte {
	tags := map[string]string{"component": e.Component, "stage": e.Stage, "reason": e.Reason, "error_class": e.class()}
	release := "byod-browser@" + e.Version
	if e.Version == "" {
		release = "byod-browser@unknown"
	}
	if e.Build != "" {
		release += "+" + e.Build
	}
	if e.Component == "exam_ui" {
		release = "byod-exam-ui@" + uiRelease
	}
	if e.Version != "" {
		tags["browser_version"] = e.Version
	}
	if e.Route != "" {
		tags["actual_route"] = e.Route
	}
	if e.Expected != "" {
		tags["expected_route"] = e.Expected
	}
	environment, level := "diagnostic-pilot", "error"
	if allUsers {
		environment = "production"
	}
	if e.Component == "installer" {
		release = "byod-setup@" + e.Version
		if diagnosticEnum(e.Reason, "started completed cancelled") {
			level = "info"
		}
	}
	at := now.UTC().Format(time.RFC3339Nano)
	crumbs := make([]map[string]any, 0, len(e.Steps))
	for _, step := range e.Steps {
		offset := step.Elapsed - e.Steps[len(e.Steps)-1].Elapsed
		crumbs = append(crumbs, map[string]any{"category": "byod." + step.Stage, "message": step.Result, "timestamp": now.Add(time.Duration(offset) * time.Millisecond).UTC().Format(time.RFC3339Nano)})
	}
	event := map[string]any{
		"event_id": e.ID, "timestamp": at, "platform": "native", "level": level, "release": release,
		"environment": environment, "logger": "byod", "tags": tags,
		"message":     "BYOD " + e.Component + "." + e.Stage + "." + e.Reason,
		"fingerprint": []string{"byod-v1", e.Component, e.Stage, e.Reason, e.class()},
		"extra": map[string]any{"http_status": e.Status, "net_error": e.NetError, "duration_bucket": e.Duration,
			"exception_type": e.Exception, "line": e.Line, "column": e.Column},
		"breadcrumbs": map[string]any{"values": crumbs},
	}
	if e.trace != nil {
		event["contexts"] = map[string]any{"trace": e.traceContext()}
		event["timestamp"] = e.trace.end.UTC()
	}
	if e.setupTrace != "" {
		event["contexts"] = map[string]any{"trace": map[string]string{
			"trace_id": e.setupTrace, "span_id": e.ID[:16], "op": "installer.install",
		}}
	}
	var body bytes.Buffer
	enc := json.NewEncoder(&body)
	_ = enc.Encode(map[string]string{"event_id": e.ID, "sent_at": at})
	_ = enc.Encode(map[string]string{"type": "event"})
	_ = enc.Encode(e.annotate(event))
	return body.Bytes()
}

type diagnosticGrant struct {
	device      *windowsDevice
	link        journey
	sessionHash []byte
	expires     time.Time
}

type diagnosticWindow struct {
	start time.Time
	count int
}

type diagnosticSink struct {
	store                  *PostgresStore
	lastPurge              time.Time
	selection              atomic.Pointer[traceSettings]
	settingsMu             sync.Mutex
	endpoint, key, release string
	allUsers               bool
	allowed                map[string]bool
	client                 *http.Client
	queue                  chan diagnostic
	relayAfter             time.Time // accessed by the delivery worker only
	cancel                 context.CancelFunc
	done                   chan struct{}
	mu                     sync.Mutex
	grants                 map[string]diagnosticGrant
	seen                   map[string]time.Time
	limits                 map[string]diagnosticWindow
	// These resolve authenticated sessions without touching exam liveness.
	account func(*http.Request) (User, string, error)
	active  func(context.Context, []byte) bool
}

func (s *Service) EnableDiagnostics(dsn, users string) error {
	return s.enableDiagnostics(dsn, users, false)
}

// The release switch is separate so an empty pilot list never means everyone.
func (s *Service) EnableDiagnosticsForAll(dsn string) error {
	return s.enableDiagnostics(dsn, "", true)
}

func (s *Service) enableDiagnostics(dsn, users string, all bool) error {
	u, err := url.Parse(dsn)
	if err != nil || u.Scheme != "https" || u.Host != "sentry.nj.cs.ac.cn" || u.Path != "/2" ||
		u.RawPath != "" || u.RawQuery != "" || u.Fragment != "" || u.User == nil ||
		!relayKey.MatchString(u.User.Username()) || u.User.String() != u.User.Username() ||
		s.Role == "data" || s.ExamStore == nil || s.diagnostics != nil {
		return errors.New("browser diagnostics require the control database and the pinned BYOD Browser public DSN")
	}
	allowed := map[string]bool{}
	if !all {
		for _, id := range strings.Split(users, ",") {
			id = strings.TrimSpace(id)
			if !pilotUserID.MatchString(id) {
				return errors.New("diagnostic pilot requires explicit BYOD user IDs")
			}
			allowed[id] = true
		}
	}
	app, err := examUIDist.ReadFile("exam-ui/dist/app.js")
	if err != nil {
		return err
	}
	d := &diagnosticSink{
		endpoint: "https://sentry.nj.cs.ac.cn/api/2/envelope/", key: u.User.Username(),
		release:  fmt.Sprintf("%x", digestToken(string(app))[:6]),
		allUsers: all, allowed: allowed, account: s.currentUser, store: s.ExamStore,
		active: func(ctx context.Context, hash []byte) bool {
			var id string
			err := s.ExamStore.db.QueryRowContext(ctx, "SELECT u.id FROM byod_user_sessions s JOIN byod_users u ON u.id=s.user_id WHERE s.token_hash=$1 AND s.expires_at>now() AND u.enabled AND u.issuer=$2", hash, s.identityIssuer()).Scan(&id)
			return err == nil && (all || allowed[id])
		},
	}
	if err := s.loadTraceSettings(d); err != nil {
		return err
	}
	d.start()
	s.diagnostics = d
	return nil
}

func (d *diagnosticSink) start() {
	d.queue = make(chan diagnostic, 128)
	d.done = make(chan struct{})
	d.grants = map[string]diagnosticGrant{}
	d.seen = map[string]time.Time{}
	d.limits = map[string]diagnosticWindow{}
	d.client = &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx, cancel := context.WithCancel(context.Background())
	d.cancel = cancel
	go func() {
		defer close(d.done)
		for {
			select {
			case <-ctx.Done():
				return
			case e := <-d.queue:
				d.send(ctx, e)
			}
		}
	}()
}

func (s *Service) CloseDiagnostics() {
	if d := s.diagnostics; d != nil {
		d.cancel()
		<-d.done
	}
}

func (d *diagnosticSink) send(ctx context.Context, e diagnostic) {
	now := e.received
	if now.IsZero() {
		now = time.Now()
	}
	if e.Component == "installer" && !d.traceEnabled("installer") {
		e.setupTrace = ""
		e.timings = nil
	}
	if len(e.Times) > 0 && d.traceEnabled(e.plan().group) {
		e.prepareTrace(now)
	}
	d.resolveJourney(ctx, &e)
	if !d.traceEnabled("device") {
		e.device = nil
	}
	// Successful performance reports emit only a transaction, never an Issue.
	if e.Component == "installer" || (e.Reason != "completed" && e.Component != "oidc") {
		d.deliver(ctx, e.ID, e.envelope(now, d.release, d.allUsers))
	}
	if e.trace != nil {
		env := "diagnostic-pilot"
		if d.allUsers {
			env = "production"
		}
		if d.deliver(ctx, e.ID, e.transaction(d.release, env)) {
			d.recordTrace(ctx, e, now)
		}
	}
	if len(e.timings) > 0 {
		// Sentry accepts only one event or transaction per envelope.
		if d.deliver(ctx, e.ID, e.installTransaction(now)) {
			d.recordTrace(ctx, e, now)
		}
	}
}

func (d *diagnosticSink) deliver(ctx context.Context, id string, body []byte) bool {
	if time.Now().Before(d.relayAfter) {
		return false
	}
	for attempt := 0; attempt < 3; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.endpoint, bytes.NewReader(body))
		if err != nil {
			return false
		}
		req.Header.Set("Content-Type", "application/x-sentry-envelope")
		req.Header.Set("X-Sentry-Auth", "Sentry sentry_version=7, sentry_client=byod-control/1.0, sentry_key="+d.key)
		resp, err := d.client.Do(req)
		status := 0
		delay := time.Second << attempt
		if err == nil {
			status = resp.StatusCode
			resp.Body.Close()
			if status >= 200 && status < 300 {
				return true
			}
			if status == 429 {
				// Apply the cooldown to the whole project, including queued items.
				until := time.Now().Add(time.Minute)
				value := resp.Header.Get("Retry-After")
				if seconds, err := strconv.ParseInt(value, 10, 32); err == nil && seconds > 0 {
					until = time.Now().Add(time.Duration(seconds) * time.Second)
				} else if when, err := http.ParseTime(value); err == nil && when.After(time.Now()) {
					until = when
				}
				d.relayAfter = until
				delay = time.Until(until)
				if delay > 10*time.Second {
					break
				}
			} else if status < 500 {
				break
			}
		}
		if attempt == 2 {
			break
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(delay + time.Duration(time.Now().Nanosecond()%250)*time.Millisecond):
		}
	}
	slog.Warn("browser_diagnostic_delivery_failed", "code", id[:12])
	return false
}

func (d *diagnosticSink) limit(key string, max int, now time.Time) bool {
	v := d.limits[key]
	if now.Sub(v.start) >= time.Minute {
		v = diagnosticWindow{start: now}
	}
	if v.count >= max {
		return false
	}
	v.count++
	d.limits[key] = v
	return true
}

func (d *diagnosticSink) prune(now time.Time) {
	for k, v := range d.grants {
		if !now.Before(v.expires) {
			delete(d.grants, k)
		}
	}
	for k, v := range d.seen {
		if !now.Before(v) {
			delete(d.seen, k)
		}
	}
	for k, v := range d.limits {
		if now.Sub(v.start) >= time.Minute {
			delete(d.limits, k)
		}
	}
}

func (s *Service) serveDiagnostic(w http.ResponseWriter, r *http.Request) {
	d := s.diagnostics
	w.Header().Set("Cache-Control", "no-store")
	if d == nil || s.Role == "data" || (r.URL.Path != diagnosticPath && r.URL.Path != diagnosticPath+"/grant" && r.URL.Path != diagnosticPath+"/startup") {
		w.WriteHeader(404)
		return
	}
	if r.Method != "POST" {
		w.WriteHeader(405)
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || r.URL.RawQuery != "" || r.Header.Get("Content-Encoding") != "" {
		w.WriteHeader(415)
		return
	}
	if r.URL.Path == diagnosticPath+"/startup" {
		s.serveStartupDiagnostic(w, r)
		return
	}
	grant := r.URL.Path == diagnosticPath+"/grant"
	native := r.Header.Get("Authorization") != ""
	now := time.Now()
	var hash []byte
	var link journey
	var device *windowsDevice
	if native {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Diagnostic ")
		if !ok || len(token) != 43 || grant || r.Header.Get("Cookie") != "" || r.Header.Get("Origin") != "" {
			w.WriteHeader(403)
			return
		}
		d.mu.Lock()
		entry := d.grants[string(digestToken(token))]
		d.mu.Unlock()
		if !now.Before(entry.expires) || !d.active(r.Context(), entry.sessionHash) {
			w.WriteHeader(401)
			return
		}
		hash = entry.sessionHash
		link = entry.link
		device = entry.device
	} else {
		user, token, err := d.account(r)
		if err != nil {
			w.WriteHeader(401)
			return
		}
		if (!d.allUsers && !d.allowed[user.ID]) || !s.validCSRF(r, token) {
			w.WriteHeader(403)
			return
		}
		hash = digestToken(token)
		device = s.readDevice(r)
		if d.allUsers && d.traceEnabled("timeline") {
			link = journeyHints(r)
			link.user = user.ID
		}
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		w.WriteHeader(413)
		return
	}
	var e diagnostic
	if grant {
		if string(bytes.TrimSpace(body)) != "{}" {
			w.WriteHeader(400)
			return
		}
	} else {
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.DisallowUnknownFields()
		if dec.Decode(&e) != nil || dec.Decode(new(any)) != io.EOF || !e.valid(native) {
			w.WriteHeader(400)
			return
		}
	}
	d.mu.Lock()
	d.prune(now)
	if !grant && !d.seen[e.ID].IsZero() {
		d.mu.Unlock()
		w.WriteHeader(202)
		return
	}
	projectLimit := 240
	if d.allUsers {
		projectLimit = 1800
	}
	limitKey, projectKey := string(hash), "project"
	if e.Reason == "completed" {
		if !d.traceEnabled(e.plan().group) {
			d.mu.Unlock()
			w.WriteHeader(202)
			return
		}
		limitKey, projectKey = "trace:"+limitKey, "trace_project"
		if len(d.queue) >= cap(d.queue)/2 {
			d.mu.Unlock()
			w.WriteHeader(429)
			return
		}
	}
	if !d.limit(limitKey, 20, now) || !d.limit(projectKey, projectLimit, now) {
		d.mu.Unlock()
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(429)
		return
	}
	if grant {
		token := randomToken(32)
		d.grants[string(digestToken(token))] = diagnosticGrant{link: link, device: device, sessionHash: hash, expires: now.Add(30 * time.Minute)}
		d.mu.Unlock()
		// A local-only login binding for matching a previous crash. It grants
		// no access, is independent of the nonce and never enters the envelope.
		binding := digestToken("byod-local-crash-v1:" + string(hash))
		s.writeJSON(w, 200, map[string]string{"nonce": token, "binding": fmt.Sprintf("%x", binding[:16])})
		return
	}
	e.link = link
	e.device = device
	if session := r.Header.Get("X-BYOD-Session"); pilotUserID.MatchString(session) {
		e.link.session = session
	}
	e.received = now
	select {
	case d.queue <- e:
		d.seen[e.ID] = now.Add(5 * time.Minute)
		d.mu.Unlock()
		slog.Info("browser_diagnostic_accepted", "code", e.ID[:12], "event_id", e.ID, "diagnostic_ref", e.Ref, "stage", e.Stage)
		w.WriteHeader(202)
	default:
		d.mu.Unlock()
		w.WriteHeader(503)
	}
}

// Before login, accept only fixed lifecycle signals and bounded launch or
// installer timings. The optional correlation handle is issued by this process.
func (s *Service) serveStartupDiagnostic(w http.ResponseWriter, r *http.Request) {
	d := s.diagnostics
	if !d.allUsers {
		w.WriteHeader(404)
		return
	}
	if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" || r.Header.Get("Referer") != "" {
		w.WriteHeader(403)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 512))
	if err != nil {
		w.WriteHeader(413)
		return
	}
	var input struct {
		Schema    int    `json:"schema"`
		Component string `json:"component"`
		Stage     string `json:"stage"`
		Reason    string `json:"reason"`
		Version   string `json:"browser_version"`
		Timings   []int  `json:"timings_ms"`
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if dec.Decode(&input) != nil || dec.Decode(new(any)) != io.EOF || input.Schema != 1 || input.Version != "160.0.8195.45" {
		w.WriteHeader(400)
		return
	}
	traced := input.Component == "installer" && r.Header.Get("X-BYOD-Setup") == "2"
	trace := r.Header.Get("X-BYOD-Setup-Trace")
	uiTrace := input.Component == "exam_ui" && input.Timings != nil
	if (!traced && !uiTrace && input.Timings != nil) || (!traced && trace != "") ||
		(trace != "" && !diagnosticID.MatchString(trace)) {
		w.WriteHeader(400)
		return
	}
	switch input.Component {
	case "installer":
		if r.Header.Get("Origin") != "" || (!traced && r.Header.Get("X-BYOD-Setup") != "1") {
			w.WriteHeader(403)
			return
		}
		failure := diagnosticEnum(input.Reason, "failed in_use disk_full invalid_package access_denied")
		if !diagnosticEnum(input.Stage, "setup install extract close_browser replace shortcuts launch") ||
			!(failure || (diagnosticEnum(input.Stage, "setup install") && diagnosticEnum(input.Reason, "started cancelled")) ||
				(input.Stage == "install" && input.Reason == "completed")) ||
			!validInstallTimings(input.Stage, input.Reason, input.Timings) {
			w.WriteHeader(400)
			return
		}
	case "exam_ui":
		if r.Header.Get("Origin") != s.ExamOrigin || r.Header.Get("X-BYOD-Startup") != "1" {
			w.WriteHeader(403)
			return
		}
		if uiTrace && input.Reason == "completed" && diagnosticEnum(input.Stage, "startup entry") {
			break
		}
		if !(input.Stage == "account_lookup" && diagnosticEnum(input.Reason, "network http_5xx invalid_json invalid_response timeout") ||
			input.Stage == "bridge" && input.Reason == "timeout") {
			w.WriteHeader(400)
			return
		}
	default:
		w.WriteHeader(400)
		return
	}
	// A caller cannot choose an event ID, session, tag or destination. Keep
	// unauthenticated volume bounded independently of authenticated failures.
	id, err := newExamUUID()
	if err != nil {
		w.WriteHeader(503)
		return
	}
	e := diagnostic{Schema: 1, ID: strings.ReplaceAll(id, "-", ""), Component: input.Component, Stage: input.Stage, Reason: input.Reason, Version: input.Version}
	e.device = s.readDevice(r)
	if d.traceEnabled("timeline") {
		e.link = journeyHints(r)
	}
	now := time.Now()
	limitKey, maxPerMinute := "prelogin", 180
	if uiTrace {
		e.Times = input.Timings
		if !e.validTrace() {
			w.WriteHeader(400)
			return
		}
		e.received = now
		if e.Reason == "completed" {
			if !d.traceEnabled("startup") {
				w.WriteHeader(202)
				return
			}
			limitKey, maxPerMinute = "entry_trace", 1800
		}
	}
	d.mu.Lock()
	d.prune(now)
	if len(d.queue) >= cap(d.queue)/2 || !d.limit(limitKey, maxPerMinute, now) {
		d.mu.Unlock()
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(429)
		return
	}
	if traced && d.traceEnabled("device") {
		w.Header().Set(deviceHeader, "1")
	}
	if traced && d.traceEnabled("installer") {
		// Unknown/expired handles start a new trace without losing the event.
		if !now.Before(d.seen["setup:"+trace]) || (input.Stage == "setup" && input.Reason == "started") {
			trace = installID(e.ID, "trace")
			d.seen["setup:"+trace] = now.Add(time.Hour)
		}
		e.setupTrace, e.timings, e.received = trace, input.Timings, now
		w.Header().Set("X-BYOD-Setup-Trace", trace)
	}
	d.queue <- e
	d.mu.Unlock()
	slog.Info("startup_diagnostic_accepted", "event_id", e.ID, "code", e.ID[:12], "component", e.Component, "stage", e.Stage, "reason", e.Reason)
	s.writeJSON(w, 202, map[string]string{"code": e.ID[:12]})
}
