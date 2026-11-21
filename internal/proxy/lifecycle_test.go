package proxy

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"
)

type lifecycleIDP struct {
	url   *url.URL
	calls atomic.Int32
}

func startLifecycleIDP(t *testing.T) *lifecycleIDP {
	t.Helper()
	idp := &lifecycleIDP{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		idp.calls.Add(1)
		switch r.URL.Path {
		case "/login":
			w.Header().Add("Set-Cookie", "idp=test-account; Path=/")
		default:
			cookies := r.Cookies()
			if len(cookies) != 1 || cookies[0].Name != "idp" || cookies[0].Value != "test-account" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if r.URL.Path == "/refresh" {
				w.Header().Add("Set-Cookie", "idp=test-account; Path=/")
			}
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	var err error
	idp.url, err = url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	return idp
}

func (idp *lifecycleIDP) replica(t *testing.T, ttl time.Duration, keys ...[]byte) *Handler {
	t.Helper()
	cfg := secureTestConfig()
	cfg.SessionTTL, cfg.CookieKeys = ttl, keys
	h, err := New(idp.url, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func lifecycleRequest(h http.Handler, method, path string, cookie *http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	res := httptest.NewRecorder()
	h.ServeHTTP(res, req)
	return res
}

func issuedCookie(t *testing.T, res *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	cookies := res.Result().Cookies()
	if res.Code != http.StatusNoContent || len(cookies) != 1 || cookies[0].Name != "IDMUX_SESSION" ||
		cookies[0].Value == "" || cookies[0].Expires.IsZero() || cookies[0].MaxAge <= 0 {
		t.Fatalf("expected one live composite cookie, status %d, cookie count %d", res.Code, len(cookies))
	}
	return cookies[0]
}

func TestRotationKeepsSessionAndOriginalDeadline(t *testing.T) {
	idp := startLifecycleIDP(t)
	oldKey, newKey := []byte("01234567890123456789012345678901"), []byte("abcdefghijklmnopqrstuvwxyz123456")
	old := idp.replica(t, time.Hour, oldKey)
	rotating := idp.replica(t, 2*time.Hour, newKey, oldKey)
	retired := idp.replica(t, 2*time.Hour, newKey)

	first := issuedCookie(t, lifecycleRequest(old, http.MethodGet, "/login?authuser=new", nil))
	read := lifecycleRequest(rotating, http.MethodGet, "/account", first)
	if read.Code != http.StatusNoContent || len(read.Result().Cookies()) != 0 {
		t.Fatal("a previous key should read the account without changing the cookie")
	}
	next := issuedCookie(t, lifecycleRequest(rotating, http.MethodGet, "/refresh", first))
	if !next.Expires.Equal(first.Expires) || next.MaxAge > first.MaxAge {
		t.Fatal("changing the writer or TTL extended an existing cookie")
	}
	if res := lifecycleRequest(retired, http.MethodGet, "/account", next); res.Code != http.StatusNoContent {
		t.Fatalf("the active key alone could not route the updated account: %d", res.Code)
	}
}
