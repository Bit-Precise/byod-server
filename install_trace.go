package byodserver

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"time"
)

// Order is part of the installer v2 wire format. A failed or cancelled
// attempt reports only the prefix it actually executed.
var installPhases = [...]string{"elevate", "extract", "close_browser", "replace", "shortcuts", "cleanup"}

func validInstallTimings(stage, reason string, ms []int) bool {
	if ms == nil {
		return true
	}
	if len(ms) == 0 || len(ms) > len(installPhases) || reason == "started" || stage == "setup" || stage == "launch" {
		return false
	}
	remaining := 3600000
	for _, duration := range ms {
		if duration < 1 || duration > remaining {
			return false
		}
		remaining -= duration
	}
	if stage != "install" {
		return installPhases[len(ms)-1] == stage
	}
	switch reason {
	case "completed":
		return len(ms) == len(installPhases)
	case "cancelled":
		return len(ms) <= 3
	default:
		return true
	}
}

// Derive distinct IDs from the random server-side event ID. Never use a
// caller-supplied identifier as a Sentry event or span ID.
func installID(eventID, label string) string {
	return hex.EncodeToString(digestToken("byod/setup/" + eventID + "/" + label)[:16])
}

func (e diagnostic) installTransaction(end time.Time) []byte {
	status := "internal_error"
	switch e.Reason {
	case "completed":
		status = "ok"
	case "cancelled":
		status = "cancelled"
	case "access_denied":
		status = "permission_denied"
	case "disk_full":
		status = "resource_exhausted"
	}

	start := end
	for _, duration := range e.timings {
		start = start.Add(-time.Duration(duration) * time.Millisecond)
	}
	root := e.ID[:16]
	cursor := start
	spans := make([]map[string]any, 0, len(e.timings))
	for i, duration := range e.timings {
		phase := installPhases[i]
		next := cursor.Add(time.Duration(duration) * time.Millisecond)
		result := "ok"
		if i == len(e.timings)-1 {
			result = status
		}
		spans = append(spans, map[string]any{
			"span_id": installID(e.ID, phase)[:16], "trace_id": e.setupTrace, "parent_span_id": root,
			"start_timestamp": cursor.UTC(), "timestamp": next.UTC(), "status": result,
			"op": "installer." + phase, "description": phase,
		})
		cursor = next
	}

	id := installID(e.ID, "transaction")
	var body bytes.Buffer
	enc := json.NewEncoder(&body)
	_ = enc.Encode(map[string]any{"event_id": id, "sent_at": end.UTC()})
	_ = enc.Encode(map[string]string{"type": "transaction"})
	_ = enc.Encode(e.annotate(map[string]any{
		"event_id": id, "type": "transaction", "platform": "native",
		"transaction": "BYOD Browser install", "transaction_info": map[string]string{"source": "custom"},
		"start_timestamp": start.UTC(), "timestamp": end.UTC(), "environment": "production",
		"release": "byod-setup@" + e.Version,
		"tags":    map[string]string{"component": "installer", "browser_version": e.Version, "reason": e.Reason, "stage": e.Stage},
		"contexts": map[string]any{"trace": map[string]string{
			"op": "installer.install", "trace_id": e.setupTrace, "span_id": root, "status": status,
		}},
		"spans": spans,
	}))
	return body.Bytes()
}
