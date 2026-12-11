//go:build browser

package lifecycle_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os/exec"
	"testing"
	"time"

	"github.com/4nass/idmux-proxy/internal/proxy"
)

func TestSessionLifecycleInChromium(t *testing.T) {
	idp := httptest.NewServer(http.HandlerFunc(testAccount))
	t.Cleanup(idp.Close)
	upstream, err := url.Parse(idp.URL)
	if err != nil {
		t.Fatal(err)
	}
	var keys [64]byte
	if _, err := rand.Read(keys[:]); err != nil {
		t.Fatal(err)
	}
	oldKey, newKey := keys[:32:32], keys[32:]

	// The path selects a rollout stage. The browser origin and cookie scope
	// stay the same for every replica.
	mux := http.NewServeMux()
	for _, stage := range []struct {
		path string
		keys [][]byte
		ttl  time.Duration
	}{
		{"/old", [][]byte{oldKey}, time.Minute},
		{"/prepared", [][]byte{oldKey, newKey}, time.Minute},
		{"/overlap", [][]byte{newKey, oldKey}, time.Hour},
		{"/current", [][]byte{newKey}, time.Hour},
		{"/short", [][]byte{oldKey}, 3 * time.Second},
	} {
		h, err := proxy.New(upstream, proxy.Config{
			IDPCookieName: "idp", SessionCookieName: "IDMUX_SESSION",
			CookieKeys: stage.keys, CookieSecure: true, CookieSameSite: "lax",
			SessionTTL: stage.ttl, MaxSessions: 2, ControlPathPrefix: "/__idmux",
		})
		if err != nil {
			t.Fatal(err)
		}
		mux.Handle(stage.path+"/", http.StripPrefix(stage.path, h))
	}
	edge := httptest.NewTLSServer(mux)
	t.Cleanup(edge.Close)
	// Trust this test certificate in Chromium without disabling TLS checks.
	pin := sha256.Sum256(edge.Certificate().RawSubjectPublicKeyInfo)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "browser.mjs")
	cmd.Env = append(cmd.Environ(), "IDMUX_TEST_ORIGIN="+edge.URL,
		"IDMUX_TEST_CERT_PIN="+base64.StdEncoding.EncodeToString(pin[:]))
	cmd.WaitDelay = 2 * time.Second
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("browser test: %v\n%s", err, output)
	}
}

func testAccount(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if len(r.CookiesNamed("IDMUX_SESSION")) != 0 {
		http.Error(w, "unexpected proxy cookie", http.StatusBadRequest)
		return
	}
	native := r.CookiesNamed("idp")
	signedIn := len(native) == 1 && native[0].Value == "demo-session" && r.URL.Query().Get("authuser") == "0"
	fresh := len(native) == 0 && r.URL.Query().Get("authuser") == "new"
	switch {
	case r.URL.Path == "/login" && fresh, r.URL.Path == "/refresh" && signedIn:
		if fresh {
			http.SetCookie(w, &http.Cookie{
				Name: "preference", Value: "compact", Path: "/", Secure: true,
				HttpOnly: true, SameSite: http.SameSiteLaxMode,
			})
		}
		http.SetCookie(w, &http.Cookie{
			Name: "idp", Value: "demo-session", Path: "/", Secure: true,
			HttpOnly: true, SameSite: http.SameSiteLaxMode,
		})
	case r.URL.Path == "/account" && signedIn:
	case r.URL.Path == "/account" && fresh:
		_, _ = fmt.Fprint(w, "Signed out")
		return
	default:
		http.Error(w, "unexpected session or route", http.StatusBadRequest)
		return
	}
	_, _ = fmt.Fprint(w, "Demo account")
}
