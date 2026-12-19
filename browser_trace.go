package byodserver

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
)

// The names are shared by the admin API, the exam shell and the delivery
// worker. Store only the global selection, never account or exam identifiers.
type traceSettings map[string]bool

var traceGroups = [...]string{"installer", "startup", "login", "exam_list", "exam_start", "xhttp", "crash", "exam_complete", "timeline", "device"}

func defaultTraces() traceSettings {
	out := traceSettings{}
	for _, k := range traceGroups {
		out[k] = true
	}
	return out
}

func (d *diagnosticSink) traces() traceSettings {
	if p := d.selection.Load(); p != nil {
		return *p
	}
	return defaultTraces()
}

func (d *diagnosticSink) traceEnabled(group string) bool {
	return d != nil && d.traces()[group]
}

func (d *diagnosticSink) traceNames() string {
	var names []string
	for _, k := range traceGroups {
		if d.traceEnabled(k) {
			names = append(names, k)
		}
	}
	return strings.Join(names, " ")
}

func (s *Service) loadTraceSettings(d *diagnosticSink) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	settings := defaultTraces()
	var raw []byte
	err := s.ExamStore.db.QueryRowContext(ctx, "SELECT settings FROM byod_trace_settings WHERE singleton").Scan(&raw)
	if err == nil {
		err = json.Unmarshal(raw, &settings)
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	d.selection.Store(&settings)
	return nil
}

// Called behind requireAdminAPI, including its Origin and CSRF checks.
func (s *Service) traceSettingsAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	d := s.diagnostics
	if d == nil {
		s.writeJSON(w, 503, map[string]string{"error": "diagnostics_disabled"})
		return
	}
	switch r.Method {
	case "GET":
		s.writeJSON(w, 200, d.traces())
	case "PUT":
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
		var values map[string]*bool
		if dec.Decode(&values) != nil || dec.Decode(new(any)) != io.EOF || len(values) != len(traceGroups) {
			w.WriteHeader(400)
			return
		}
		settings := traceSettings{}
		for _, k := range traceGroups {
			if values[k] == nil {
				w.WriteHeader(400)
				return
			}
			settings[k] = *values[k]
		}
		raw, _ := json.Marshal(settings)
		d.settingsMu.Lock()
		defer d.settingsMu.Unlock()
		_, err := s.ExamStore.db.ExecContext(r.Context(), `INSERT INTO byod_trace_settings (singleton,settings) VALUES (TRUE,$1) ON CONFLICT (singleton) DO UPDATE SET settings=excluded.settings`, string(raw))
		if err != nil {
			s.userError(w, err)
			return
		}
		d.selection.Store(&settings)
		s.writeJSON(w, 200, settings)
	default:
		w.WriteHeader(405)
	}
}

type tracePlan struct {
	group, op, name string
	phases          []string
}

func (e diagnostic) plan() tracePlan {
	switch e.Component {
	case "installer":
		return tracePlan{group: "installer"}
	case "oidc":
		return tracePlan{"login", "browser.login", "BYOD Connect login", []string{"authorization", "exchange", "session"}}
	case "exam_ui":
		switch e.Stage {
		case "complete":
			return tracePlan{"exam_complete", "exam.complete", "BYOD exam submission", []string{"request"}}
		case "startup":
			return tracePlan{"startup", "browser.startup", "BYOD Browser startup", []string{"process_to_bridge", "bridge_to_shell"}}
		case "entry":
			return tracePlan{"startup", "browser.entry", "BYOD exam entry", []string{"shell_load"}}
		case "exam_list":
			if e.Reason == "completed" {
				return tracePlan{"exam_list", "exam.list", "BYOD exam list", []string{"account_lookup", "list_load"}}
			}
		case "start":
			if e.Reason == "completed" {
				return tracePlan{"exam_start", "exam.start", "BYOD exam start", []string{"start_request", "ticket_and_policy"}}
			}
		}
		if diagnosticEnum(e.Stage, "account_lookup exam_list") {
			return tracePlan{"exam_list", "exam.list", "BYOD exam list", []string{e.Stage}}
		}
		if diagnosticEnum(e.Stage, "start session_create config session_restore ticket") {
			return tracePlan{"exam_start", "exam." + e.Stage, "BYOD exam " + e.Stage, []string{e.Stage}}
		}
	case "network":
		if e.Reason == "completed" {
			return tracePlan{"xhttp", "xhttp.connect", "BYOD XHTTP connect", []string{"download", "first_packet", "vless_response"}}
		}
		return tracePlan{"xhttp", "xhttp.connect", "BYOD XHTTP connect", []string{e.Stage}}
	case "browser":
		if e.Stage == "startup" && e.Reason == "previous_crash" {
			return tracePlan{"crash", "browser.crash", "BYOD browser crash", []string{"diagnostic_window"}}
		}
		if e.Stage == "renderer" && diagnosticEnum(e.Reason, "crash oom") {
			return tracePlan{"crash", "renderer.crash", "BYOD renderer crash", []string{"policy_to_crash"}}
		}
	}
	return tracePlan{}
}

func (e diagnostic) validTrace() bool {
	if e.Age < 0 || e.Age > 1800 || (e.Age != 0 && (e.Component != "browser" || e.Stage != "startup" || e.Reason != "previous_crash" || len(e.Times) == 0)) {
		return false
	}
	if e.Times == nil {
		return e.Reason != "completed"
	}
	plan := e.plan()
	if len(e.Times) == 0 || len(e.Times) != len(plan.phases) {
		return false
	}
	total := 0
	for _, v := range e.Times {
		if v < 0 || v > 1800000 {
			return false
		}
		total += v
	}
	if e.Component == "network" && e.Reason == "completed" {
		return e.Stage == "vless_response" && e.Times[2] >= max(e.Times[0], e.Times[1])
	}
	if e.Stage == "startup" && e.Component == "browser" {
		return total%1000 == 0 && total+e.Age*1000 <= 1800000
	}
	if e.Component == "exam_ui" && diagnosticEnum(e.Stage, "startup entry") {
		return total <= 240000
	}
	return total <= 1800000
}

// Convert only validated durations and compile-time labels to Sentry data.
// Never reuse a supplied ID as a trace, or infer timings from breadcrumbs.
type browserTrace struct {
	plan     tracePlan
	id, root string
	end      time.Time
}

func (e *diagnostic) prepareTrace(now time.Time) {
	id, err := newExamUUID()
	if err != nil {
		return
	}
	id = strings.ReplaceAll(id, "-", "")
	e.trace = &browserTrace{e.plan(), id, installID(id, "root")[:16], now.Add(-time.Duration(e.Age) * time.Second)}
}

func (e diagnostic) traceContext() map[string]string {
	t := e.trace
	status := "ok"
	if e.Reason != "completed" {
		status = "internal_error"
		if e.Reason == "timeout" {
			status = "deadline_exceeded"
		}
	}
	return map[string]string{"trace_id": t.id, "span_id": t.root, "op": t.plan.op, "status": status}
}

func (e diagnostic) transaction(release, env string) []byte {
	t := e.trace
	root := e.traceContext()
	end := t.end.UTC()
	total := 0
	for _, v := range e.Times {
		total += v
	}
	overlap := t.plan.group == "xhttp" && len(e.Times) == 3
	if overlap {
		total = e.Times[2]
	}
	start := end.Add(-time.Duration(total) * time.Millisecond)
	spans := make([]map[string]any, 0, len(e.Times))
	cursor := start
	for i, ms := range e.Times {
		phase := t.plan.phases[i]
		next := cursor.Add(time.Duration(ms) * time.Millisecond)
		if overlap {
			cursor = start
			next = start.Add(time.Duration(ms) * time.Millisecond)
			if i == 2 {
				cursor = start.Add(time.Duration(max(e.Times[0], e.Times[1])) * time.Millisecond)
			}
		}
		status := "ok"
		if i == len(e.Times)-1 {
			status = root["status"]
		}
		spans = append(spans, map[string]any{"span_id": installID(t.id, phase)[:16], "parent_span_id": t.root, "trace_id": t.id,
			"op": t.plan.op + "." + phase, "description": phase, "status": status, "start_timestamp": cursor, "timestamp": next})
		cursor = next
	}
	switch e.Component {
	case "oidc":
		release = "byod-control@" + release
	case "exam_ui":
		release = "byod-exam-ui@" + release
	default:
		release = "byod-browser@" + e.Version
		if e.Build != "" {
			release += "+" + e.Build
		}
	}
	id := installID(t.id, "transaction")
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	_ = enc.Encode(map[string]any{"event_id": id, "sent_at": time.Now().UTC()})
	_ = enc.Encode(map[string]string{"type": "transaction"})
	_ = enc.Encode(e.annotate(map[string]any{"event_id": id, "type": "transaction", "platform": "native", "transaction": t.plan.name,
		"transaction_info": map[string]string{"source": "custom"}, "start_timestamp": start, "timestamp": end,
		"environment": env, "release": release, "tags": map[string]string{"component": e.Component, "scenario": t.plan.group, "stage": e.Stage, "reason": e.Reason, "browser_version": e.Version},
		"contexts": map[string]any{"trace": root}, "spans": spans}))
	return b.Bytes()
}

// Authorization time includes user interaction at Connect. Only a valid,
// one-time browser login state can complete this measurement.
func (s *Service) traceLogin(began, callback, exchanged time.Time, result, user string) {
	d := s.diagnostics
	if began.IsZero() || !d.traceEnabled("login") || !d.allUsers {
		return
	}
	now := time.Now()
	if callback.Before(began) || now.Sub(began) > 12*time.Minute {
		return
	}
	ms := []int{int(callback.Sub(began).Milliseconds()), int(exchanged.Sub(callback).Milliseconds())}
	if result != "exchange_failed" {
		ms = append(ms, int(now.Sub(exchanged).Milliseconds()))
	}
	id, err := newExamUUID()
	if err != nil {
		return
	}
	e := diagnostic{link: journey{user: user}, Component: "oidc", Stage: "login", Reason: result, ID: strings.ReplaceAll(id, "-", ""), Times: ms, received: now}
	if len(d.queue) >= cap(d.queue)/2 {
		return
	}
	select {
	case d.queue <- e:
	default:
	}
}
