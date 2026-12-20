package byodserver

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

// Device data is optional. A malformed or obsolete header must never prevent
// a diagnostic, native grant or installation from working. Keep it out of the
// timeline index, request logs and OIDC URLs.
const deviceHeader = "X-BYOD-Device"

type windowsDevice struct {
	Build                    int    `json:"build"`
	Patch                    int    `json:"patch"`
	OS                       string `json:"os"`
	Server                   bool
	Arch, CPU, Vendor, Model string
	Threads, Installed, RAM  int
	Free                     *int
	Remote, Touch            *bool
	Width, Height, Scale     int
	Power, Network           string
	Fingerprint              string
	hardwareID               string
}

var (
	deviceDigest = regexp.MustCompile("^[0-9a-f]{64}$")
	// Windows firmware descriptions are not arbitrary telemetry strings.
	deviceText   = regexp.MustCompile("^[a-zA-Z0-9 ._()+,™®&'一-鿿-]+$")
	deviceNumber = regexp.MustCompile("(?i)([a-f0-9]{12}|[a-f0-9]{8}-[a-f0-9]{4}|[0-9]{1,3}([.][0-9]{1,3}){3})")
)

func encodeMacKernelBuild(patch int) string {
	major := patch / 100000
	minorIdx := (patch / 1000) % 100
	rev := patch % 1000
	if major >= 10 && major <= 99 && minorIdx >= 1 && minorIdx <= 26 && rev >= 0 && rev <= 999 {
		return strconv.Itoa(major) + string(rune('A'+minorIdx-1)) + strconv.Itoa(rev)
	}
	return strconv.Itoa(patch)
}

func deviceLabel(s string, limit int) string {
	if len(s) > limit || !deviceText.MatchString(s) || deviceNumber.MatchString(s) {
		return ""
	}
	s = strings.Join(strings.Fields(s), " ")
	switch strings.ToLower(s) {
	case "", "default string", "system product name", "system manufacturer", "to be filled by o.e.m.", "none", "unknown", "n/a":
		return ""
	}
	return s
}

func (s *Service) readDevice(r *http.Request) *windowsDevice {
	if !s.diagnostics.traceEnabled("device") {
		return nil
	}
	values := r.Header.Values(deviceHeader)
	if len(values) != 1 || len(values[0]) > 1368 {
		return nil
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(values[0])
	if err != nil || len(raw) > 1024 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var w windowsDevice
	if dec.Decode(&w) != nil || dec.Decode(new(any)) != io.EOF || w.Patch < 0 || w.Patch > 9999999 {
		return nil
	}
	if w.OS == "macos" {
		if w.Build < 100000 || w.Build > 999999 {
			return nil
		}
	} else if w.OS == "" {
		if w.Build < 10240 || w.Build > 99999 {
			return nil
		}
	} else {
		return nil
	}
	if !diagnosticEnum(w.Arch, "x86 x86_64 arm64") {
		w.Arch = ""
	}
	if !diagnosticEnum(w.Network, "slow-2g 2g 3g 4g") {
		w.Network = ""
	}
	if !diagnosticEnum(w.Power, "ac battery") {
		w.Power = ""
	}
	w.CPU = deviceLabel(strings.ReplaceAll(w.CPU, " @ ", " "), 128)
	w.Vendor = deviceLabel(w.Vendor, 80)
	w.Model = deviceLabel(w.Model, 96)
	if deviceDigest.MatchString(w.Fingerprint) && len(s.PolicySecret) > 0 {
		// The input is already scoped and hashed on the client. Never forward the
		// original digest, even to our own Relay. Separate environments by key.
		mac := hmac.New(sha256.New, s.PolicySecret)
		mac.Write([]byte("byod/sentry/device/v1/" + w.Fingerprint))
		w.hardwareID = hex.EncodeToString(mac.Sum(nil)[:16])
		if w.OS == "macos" {
			w.Fingerprint = "iokit"
		} else {
			w.Fingerprint = "smbios"
		}
	} else if !diagnosticEnum(w.Fingerprint, "placeholder missing unavailable") {
		w.Fingerprint = "unavailable"
	}
	return &w
}

func (w *windowsDevice) annotate(payload map[string]any, tags map[string]string) {
	if w == nil {
		return
	}
	contexts, ok := payload["contexts"].(map[string]any)
	if !ok {
		contexts = map[string]any{}
		payload["contexts"] = contexts
	}
	if w.OS == "macos" {
		major, minor, bugfix := w.Build/10000, (w.Build/100)%100, w.Build%100
		version := strconv.Itoa(major) + "." + strconv.Itoa(minor)
		if bugfix > 0 {
			version += "." + strconv.Itoa(bugfix)
		}
		osCtx := map[string]string{"name": "macOS", "version": version}
		if w.Patch > 0 {
			build := encodeMacKernelBuild(w.Patch)
			osCtx["build"] = build
			tags["macos_build"] = build
		}
		contexts["os"] = osCtx
		tags["macos_version"] = version
	} else {
		version := "10"
		if w.Server {
			version = "Server"
		} else if w.Build >= 22000 {
			version = "11"
		}
		build := strconv.Itoa(w.Build) + "." + strconv.Itoa(w.Patch)
		contexts["os"] = map[string]string{"name": "Windows", "version": version, "build": build}
		tags["windows_version"] = version
		tags["windows_build"] = build
	}
	tags["hardware_source"] = w.Fingerprint
	if w.hardwareID != "" {
		tags["hardware_id"] = w.hardwareID
	}
	device := map[string]any{}
	contexts["device"] = device
	if w.Arch != "" {
		device["arch"] = w.Arch
		tags["device_arch"] = w.Arch
	}
	if w.Model != "" {
		device["model"] = w.Model
		tags["device_model"] = w.Model
	}
	if w.Vendor != "" {
		device["manufacturer"] = w.Vendor
		tags["device_vendor"] = w.Vendor
	}
	if w.CPU != "" {
		device["processor_description"] = w.CPU
		tags["cpu_model"] = w.CPU
	}
	if w.Threads > 0 && w.Threads <= 4096 {
		device["processor_count"] = w.Threads
		tags["cpu_threads"] = strconv.Itoa(w.Threads)
	}
	const maxMiB = 64 * 1024 * 1024
	if w.Installed > 0 && w.Installed <= maxMiB {
		tags["installed_ram_mib"] = strconv.Itoa(w.Installed)
	}
	if w.RAM > 0 && w.RAM <= maxMiB {
		device["memory_size"] = int64(w.RAM) << 20
		if w.Free != nil && *w.Free >= 0 && *w.Free <= w.RAM {
			device["free_memory"] = int64(*w.Free/256) << 28
		}
	}
	if w.Width >= 200 && w.Width <= 16384 && w.Height >= 200 && w.Height <= 16384 {
		tags["screen_css"] = strconv.Itoa(w.Width) + "x" + strconv.Itoa(w.Height)
	}
	if w.Scale >= 25 && w.Scale <= 1000 {
		tags["pixel_ratio_pct"] = strconv.Itoa(w.Scale)
	}
	if w.Touch != nil {
		tags["touch"] = strconv.FormatBool(*w.Touch)
	}
	if w.Remote != nil {
		tags["remote_session"] = strconv.FormatBool(*w.Remote)
	}
	if w.Power != "" {
		tags["power_source"] = w.Power
	}
	if w.Network != "" {
		tags["effective_network"] = w.Network
	}
}
