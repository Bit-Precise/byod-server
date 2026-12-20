package byodserver

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const pcFixture = `{"build":26100,"patch":2894,"cpu":"Intel(R) Core(TM) i7-10700 CPU @ 2.90GHz","threads":16,"arch":"x86_64","vendor":"Example","model":"测试电脑 13","ram":16000,"installed":16384,"free":7189,"network":"4g","remote":false,"width":1920,"height":1080,"scale":125,"touch":true,"power":"ac","fingerprint":"%s"}`

func pcHeader(body string) string {
	return base64.StdEncoding.EncodeToString([]byte(body))
}

func TestDeviceBoundary(t *testing.T) {
	s := &Service{PolicySecret: []byte("fixture"), diagnostics: &diagnosticSink{}}
	rawFingerprint := strings.Repeat("f1", 32)
	read := func(body string) *windowsDevice {
		r := httptest.NewRequest("POST", diagnosticPath, nil)
		r.Header.Set(deviceHeader, pcHeader(body))
		return s.readDevice(r)
	}
	for _, input := range []string{`{"build":22621,"serial":"not allowed"}`, `{"build":0}`, `{"build":22621}{}`, `{"build":22621}` + strings.Repeat(" ", 1024), `{"build":22621,"model":42}`} {
		if read(input) != nil {
			t.Error("invalid snapshot accepted")
		}
	}
	pc := read(fmt.Sprintf(pcFixture, rawFingerprint))
	if pc == nil || pc.Fingerprint != "smbios" || len(pc.hardwareID) != 32 || pc.hardwareID == rawFingerprint[:32] {
		t.Fatal("hardware identity")
	}
	other := read(fmt.Sprintf(pcFixture, rawFingerprint))
	if other.hardwareID != pc.hardwareID {
		t.Fatal("reinstall changed hardware hint")
	}
	s.PolicySecret = []byte("different environment")
	if read(fmt.Sprintf(pcFixture, rawFingerprint)).hardwareID == pc.hardwareID {
		t.Fatal("hardware id not keyed")
	}
	for _, missing := range []string{"placeholder", "missing", "unavailable", "arbitrary"} {
		if read(fmt.Sprintf(pcFixture, missing)).hardwareID != "" {
			t.Fatal("fabricated identifier")
		}
	}
	dirty := read(`{"build":26100,"model":"https://private.invalid/","vendor":"a@b.invalid","cpu":"192.168.2.10","fingerprint":"abcdef-raw-uuid","network":"secret","arch":"private"}`)
	if dirty == nil || dirty.hardwareID != "" || dirty.Model != "" || dirty.CPU != "" || dirty.Vendor != "" || dirty.Arch != "" || dirty.Network != "" {
		t.Fatal("invalid device data retained")
	}
	macDevice := read(fmt.Sprintf(`{"os":"macos","build":270300,"patch":2603062,"cpu":"Apple M5 Pro","threads":18,"arch":"arm64","vendor":"Apple Inc.","model":"Mac17,9","ram":49152,"installed":49152,"free":24576,"power":"ac","remote":false,"fingerprint":"%s"}`, rawFingerprint))
	if macDevice == nil || macDevice.Fingerprint != "iokit" || len(macDevice.hardwareID) != 32 || macDevice.Model != "Mac17,9" || macDevice.CPU != "Apple M5 Pro" {
		t.Fatal("macos hardware snapshot rejected")
	}
	macPayload, macTags := map[string]any{}, map[string]string{}
	macDevice.annotate(macPayload, macTags)
	if macTags["macos_version"] != "27.3" || macTags["macos_build"] != "26C62" || macTags["windows_version"] != "" || macTags["device_model"] != "Mac17,9" {
		t.Fatal("macos device annotation mismatch")
	}
	for _, badMac := range []string{`{"os":"linux","build":270300}`, `{"os":"macos","build":26100}`, `{"os":"","build":270300}`} {
		if read(badMac) != nil {
			t.Fatal("mismatched os/build accepted")
		}
	}
}

func TestDeviceRelayAndSwitch(t *testing.T) {
	wire := make(chan []byte, 12)
	s := diagnosticService(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if r.Header.Get(deviceHeader) != "" {
			t.Error("forwarded header")
		}
		wire <- b
	})
	s.diagnostics.allUsers = true
	raw := strings.Repeat("a1", 32)
	header := pcHeader(fmt.Sprintf(pcFixture, raw))
	var hardware string
	check := func(expect bool) {
		t.Helper()
		var b []byte
		select {
		case b = <-wire:
		case <-time.After(2 * time.Second):
			t.Fatal("missing event")
		}
		if bytes.Contains(b, []byte(raw)) || bytes.Contains(b, []byte(header)) {
			t.Fatal("raw fingerprint")
		}
		var event struct {
			Tags     map[string]string
			Contexts struct {
				Device map[string]any
				OS     map[string]string
				Trace  map[string]string
			}
		}
		if json.Unmarshal(bytes.Split(b, []byte("\n"))[2], &event) != nil {
			t.Fatal("invalid envelope")
		}
		d, tags := event.Contexts.Device, event.Tags
		if !expect {
			if d != nil || event.Contexts.OS != nil || tags["hardware_id"] != "" || tags["cpu_model"] != "" {
				t.Fatal("device switch ignored")
			}
			return
		}
		if hardware == "" {
			hardware = tags["hardware_id"]
		}
		if len(hardware) != 32 || tags["hardware_id"] != hardware || tags["windows_build"] != "26100.2894" || tags["cpu_model"] == "" || tags["installed_ram_mib"] != "16384" || tags["screen_css"] != "1920x1080" || event.Contexts.OS["version"] != "11" || d["model"] != "测试电脑 13" || d["processor_count"] != float64(16) || d["memory_size"] != float64(16000<<20) || d["free_memory"] != float64(7168<<20) {
			t.Fatal("missing device context")
		}
	}
	setup := func(enabled bool) {
		r := httptest.NewRequest("POST", s.ExamOrigin+diagnosticPath+"/startup", strings.NewReader(`{"schema":1,"component":"installer","stage":"install","reason":"completed","browser_version":"160.0.8195.45","timings_ms":[1,2,3,4,5,6]}`))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-BYOD-Setup", "2")
		r.Header.Set(deviceHeader, header)
		if (checkDiagnostic(t, s, r, 202).Header().Get(deviceHeader) == "1") != enabled {
			t.Fatal("incorrect installer switch")
		}
		check(enabled)
		check(enabled)
	}
	setup(true)
	ui := diagnosticRequest(s, diagnosticPath, diagnosticFixtureJSON, pilotID, "")
	ui.Header.Set(deviceHeader, header)
	checkDiagnostic(t, s, ui, 202)
	check(true)
	grant := diagnosticRequest(s, diagnosticPath+"/grant", "{}", pilotID, "")
	grant.Header.Set(deviceHeader, header)
	var g struct{ Nonce string }
	if json.Unmarshal(checkDiagnostic(t, s, grant, 200).Body.Bytes(), &g) != nil {
		t.Fatal("grant")
	}
	native := func(n int, on bool) {
		r := diagnosticRequest(s, diagnosticPath, fmt.Sprintf(`{"schema":1,"event_id":"%032x","component":"network","stage":"vless_response","reason":"completed","timings_ms":[5,6,7]}`, n), "", g.Nonce)
		r.Header.Set(deviceHeader, pcHeader(fmt.Sprintf(pcFixture, strings.Repeat("ba", 32))))
		checkDiagnostic(t, s, r, 202)
		check(on)
	}
	native(1, true)
	off := defaultTraces()
	off["device"] = false
	s.diagnostics.selection.Store(&off)
	native(2, false)
	setup(false)
}
