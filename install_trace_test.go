package byodserver

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestInstallerTrace(t *testing.T) {
	wire := make(chan []byte, 12)
	s := diagnosticService(t, func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		wire <- data
	})
	s.diagnostics.allUsers = true
	post := func(stage, reason, extra, protocol, trace string, status int) string {
		body := fmt.Sprintf(`{"schema":1,"component":"installer","browser_version":"160.0.8195.45","stage":%q,"reason":%q%s}`, stage, reason, extra)
		r := httptest.NewRequest("POST", s.ExamOrigin+diagnosticPath+"/startup", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-BYOD-Setup", protocol)
		r.Header.Set("X-BYOD-Setup-Trace", trace)
		r.Header.Set("User-Agent", "private@invalid")
		return checkDiagnostic(t, s, r, status).Header().Get("X-BYOD-Setup-Trace")
	}
	const timings = `,"timings_ms":[200,3456,11,80,40,2]`
	for _, bad := range []string{
		`,"url":"private"`, `,"trace_id":"01234567890123456789012345678901"`,
		`,"timings_ms":[]`, `,"timings_ms":[1,2,3,4,5,6,7]`, `,"timings_ms":[1,2,3,4,5]`,
		`,"timings_ms":[1,2,3,4,5,-1]`, `,"timings_ms":[1,2,3,4,5,3600000]`,
		`,"timings_ms":[1,2,3,4,5,"private"]`, `,"timings_ms":[1,2,3,4,5,0]`,
	} {
		post("install", "completed", bad, "2", "", 400)
	}
	post("install", "completed", timings, "1", "", 400)
	post("install", "completed", timings, "2", "private", 400)
	post("install", "started", timings, "2", "", 400)
	post("setup", "started", timings, "2", "", 400)
	post("extract", "failed", timings, "2", "", 400)
	post("install", "cancelled", timings, "2", "", 400)
	fake := strings.Repeat("f", 32)
	trace := post("setup", "started", "", "2", fake, 202)
	if !diagnosticID.MatchString(trace) || trace == fake {
		t.Fatal("trace must be server issued")
	}
	if post("install", "started", "", "2", trace, 202) != trace || post("install", "completed", timings, "2", trace, 202) != trace {
		t.Fatal("lost correlation")
	}
	type span struct {
		Op     string
		Trace  string `json:"trace_id"`
		ID     string `json:"span_id"`
		Parent string `json:"parent_span_id"`
		Status string
		Start  time.Time `json:"start_timestamp"`
		End    time.Time `json:"timestamp"`
	}
	type event struct {
		ID       string    `json:"event_id"`
		Start    time.Time `json:"start_timestamp"`
		End      time.Time `json:"timestamp"`
		Contexts struct{ Trace span }
		Spans    []span
	}
	read := func(kind string) event {
		t.Helper()
		var b []byte
		select {
		case b = <-wire:
		case <-time.After(3 * time.Second):
			t.Fatal("missing " + kind)
		}
		for _, forbidden := range []string{"private", fake, "user_agent", "X-BYOD", "timings_ms", "User Data", "request_id", "cookie", "user_id", "http://", "https://"} {
			if bytes.Contains(b, []byte(forbidden)) {
				t.Fatalf("leaked %s", forbidden)
			}
		}
		var header map[string]string
		var item struct{ Type string }
		var ev event
		dec := json.NewDecoder(bytes.NewReader(b))
		if dec.Decode(&header) != nil || dec.Decode(&item) != nil || dec.Decode(&ev) != nil || item.Type != kind || header["event_id"] != ev.ID || ev.Contexts.Trace.Trace != trace {
			t.Fatalf("bad %s envelope: %s", kind, b)
		}
		return ev
	}
	read("event")
	read("event")
	done := read("event")
	tx := read("transaction")
	root := tx.Contexts.Trace
	if root.Status != "ok" || root.ID != done.Contexts.Trace.ID || root.Op != "installer.install" || tx.ID == done.ID || len(tx.Spans) != 6 || tx.End != done.End {
		t.Fatal("invalid transaction linkage")
	}
	want := []int64{200, 3456, 11, 80, 40, 2}
	cursor := tx.Start
	seen := map[string]bool{root.ID: true}
	for i, child := range tx.Spans {
		if child.Trace != trace || child.Parent != root.ID || len(child.ID) != 16 || seen[child.ID] || child.Op != "installer."+installPhases[i] || child.Status != "ok" || child.Start != cursor || child.End.Sub(cursor).Milliseconds() != want[i] {
			t.Fatalf("invalid child %d", i)
		}
		cursor = child.End
		seen[child.ID] = true
	}
	if cursor != tx.End {
		t.Fatal("incorrect trace duration")
	}
	for _, tc := range []struct{ stage, reason, status string }{{"install", "cancelled", "cancelled"}, {"extract", "disk_full", "resource_exhausted"}} {
		post(tc.stage, tc.reason, `,"timings_ms":[3,99]`, "2", trace, 202)
		read("event")
		part := read("transaction")
		if part.Contexts.Trace.Status != tc.status || len(part.Spans) != 2 || part.Spans[1].Status != tc.status || part.Spans[0].Status != "ok" {
			t.Fatal("unexpected partial trace")
		}
	}
	if got := post("install", "started", "", "2", fake, 202); got == fake || got == trace {
		t.Fatal("accepted unknown trace")
	}
	s.diagnostics.mu.Lock()
	s.diagnostics.seen["setup:"+trace] = time.Now().Add(-time.Minute)
	s.diagnostics.mu.Unlock()
	if got := post("install", "started", "", "2", trace, 202); got == trace {
		t.Fatal("accepted expired trace")
	}
}
