package byodserver

// Opt-in loopback-only fixture for the actual Windows Chromium client.
// BYOD_NATIVE_FIXTURE must name a new JSON file in a private temporary dir.
// No production credentials, system trust changes or public listeners.
import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestNativeXHTTPFixture(t *testing.T) {
	path := os.Getenv("BYOD_NATIVE_FIXTURE")
	if path == "" {
		t.Skip("set BYOD_NATIVE_FIXTURE to run the manual native browser fixture")
	}
	var inner, downloads, uploads atomic.Int64
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inner.Add(1)
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/native-smoke?token=secret#fragment", http.StatusFound)
			return
		}
		if r.Method == "POST" {
			time.Sleep(200 * time.Millisecond) // Exercise concurrent source connections.
			// HTTP/1.1's default server mode drains unread request bytes when
			// writing a response. Read the entire upload before echoing it.
			body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8<<20))
			if err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			_, _ = w.Write(body)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = io.WriteString(w, "<!doctype html><title>BYOD native XHTTP OK</title><p>Source TLS over VLESS/XHTTP</p>")
	}))
	defer upstream.Close()
	// A different self-signed key is deliberately NOT covered by the launcher's
	// fixture SPKI exception. The native client must reject it inside the tunnel.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	var badInner atomic.Int64
	badSource := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		badInner.Add(1)
		_, _ = io.WriteString(w, "untrusted source must not load")
	}))
	badSource.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	badSource.StartTLS()
	defer badSource.Close()
	s, front, session, uuid := xhttpTestService(t, upstream.URL)
	// xhttpTestService already started a verified HTTPS endpoint. Install a
	// wrapper before clients connect, retaining its TLS/HTTP2 configuration.
	stop := make(chan struct{})
	var stopOnce sync.Once
	var protoMu sync.Mutex
	protocols := map[string]int{}
	// Optional real UI + diagnostic ingress with a synthetic account. The
	// fake Relay keeps only events reconstructed by the production sink.
	var diag *Service
	var nonce string
	var captured []map[string]any
	var received, rejected atomic.Int64
	var early, listed atomic.Bool
	if os.Getenv("BYOD_NATIVE_DIAGNOSTICS") == "1" {
		diag = diagnosticService(t, func(w http.ResponseWriter, r *http.Request) {
			dec := json.NewDecoder(r.Body)
			var item map[string]any
			for i := 0; i < 3; i++ {
				item = nil
				if dec.Decode(&item) != nil {
					t.Error("invalid envelope")
					w.WriteHeader(400)
					return
				}
			}
			protoMu.Lock()
			captured = append(captured, item)
			protoMu.Unlock()
			w.WriteHeader(200)
		})
		diag.diagnostics.allUsers = true
		nonce = testGrant(t, diag, pilotID)
	}
	front.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if diag != nil {
			switch r.URL.Path {
			case "/":
				http.SetCookie(w, &http.Cookie{Name: diag.loginCookieName(), Value: pilotID, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteNoneMode})
				serveExamUIDocument(w, r, "index.html", diag.diagnostics)
				return
			case "/exam-assets/style.css":
				serveExamUI(w, r, "style.css")
				return
			case "/exam-assets/app.js":
				serveExamUI(w, r, "app.js")
				return
			case "/auth/me":
				diag.writeJSON(w, 200, map[string]any{"csrf_token": diag.csrfToken(pilotID), "capabilities": map[string]bool{"diagnostics": true}})
				return
			case "/v1/exams/available":
				if listed.Swap(true) {
					diag.writeJSON(w, 200, []string{})
				} else {
					http.Error(w, "student@example.org /private?token=secret", 503)
				}
				return
			case diagnosticPath, diagnosticPath + "/grant", diagnosticPath + "/startup":
				received.Add(1)
				rec := httptest.NewRecorder()
				diag.ServeHTTP(rec, r)
				if rec.Code >= 400 {
					rejected.Add(1)
					t.Logf("diagnostics rejected status=%d", rec.Code)
				}
				for key, v := range rec.Header() {
					w.Header()[key] = v
				}
				w.WriteHeader(rec.Code)
				_, _ = w.Write(rec.Body.Bytes())
				return
			}
		}
		if strings.HasPrefix(r.URL.Path, "/v1/sessions/") {
			s.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, xhttpPath) {
			if r.Method == "GET" {
				downloads.Add(1)
			} else if r.Method == "POST" {
				uploads.Add(1)
			}
			protoMu.Lock()
			protocols[r.Proto]++
			protoMu.Unlock()
			if early.Load() {
				// Successful GET and packet-up, but no VLESS header.
				_, _ = io.Copy(io.Discard, r.Body)
				w.WriteHeader(200)
				return
			}
			s.serveXHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/fixture/") {
			if r.Header.Get("Authorization") != "Bearer "+uuid {
				w.WriteHeader(403)
				return
			}
			if diag != nil && (r.URL.Path == "/fixture/early" || r.URL.Path == "/fixture/normal") {
				early.Store(r.URL.Path == "/fixture/early")
			}
			s.mu.RLock()
			events := append([]ExamEvent(nil), s.events[session["session_id"]]...)
			s.mu.RUnlock()
			protoMu.Lock()
			s.xhttp.mu.Lock()
			active := len(s.xhttp.sessions)
			s.xhttp.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"inner": inner.Load(), "downloads": downloads.Load(), "uploads": uploads.Load(), "protocols": protocols, "active": active,
				"diagnostics": captured, "diagnostic_requests": received.Load(), "diagnostic_rejections": rejected.Load(),
				"bad_inner": badInner.Load(),
				"events":    events,
			})
			protoMu.Unlock()
			if r.URL.Path == "/fixture/stop" {
				stopOnce.Do(func() { close(stop) })
			}
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, "<!doctype html><title>BYOD isolated control fixture</title>")
	})
	digest := sha256.Sum256(front.Certificate().RawSubjectPublicKeyInfo)
	metadata := map[string]any{
		"diagnostic_nonce": nonce,
		"front":            front.URL, "source": upstream.URL, "bad_source": badSource.URL, "ticket": uuid,
		"audit_session_id": session["session_id"], "audit_token": session["browser_token"],
		"spki":        base64.StdEncoding.EncodeToString(digest[:]),
		"certificate": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: front.Certificate().Raw})),
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.NewEncoder(f).Encode(metadata); err != nil {
		f.Close()
		t.Fatal(err)
	}
	f.Close()
	t.Log("Native fixture ready; expires in 10 minutes")
	select {
	case <-stop:
	case <-time.After(10 * time.Minute):
		t.Fatal("native fixture timed out")
	}
}
