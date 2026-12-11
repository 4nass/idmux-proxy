package proxy

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type lifecycleIDP struct {
	url   *url.URL
	calls atomic.Int32
}

func startLifecycleIDP(t *testing.T, beforeRefresh func()) *lifecycleIDP {
	t.Helper()
	idp := &lifecycleIDP{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		idp.calls.Add(1)
		w.Header().Set("Cache-Control", "public, max-age=600")
		switch r.URL.Path {
		case "/login":
			w.Header().Add("Set-Cookie", "idp=test-account; Path=/")
		case "/start":
			http.SetCookie(w, &http.Cookie{
				Name: "login_state", Value: "test-transaction", Path: "/",
				Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
			})
		case "/public":
			// A public resource that does not read or write a session.
		default:
			cookies := r.Cookies()
			if len(cookies) != 1 || cookies[0].Name != "idp" || cookies[0].Value != "test-account" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if r.URL.Path == "/refresh" {
				if beforeRefresh != nil {
					beforeRefresh()
				}
				w.Header().Add("Set-Cookie", "idp=test-account; Path=/")
			}
			if r.URL.Path == "/large" {
				w.Header().Add("Set-Cookie", "idp="+strings.Repeat("x", 3000)+"; Path=/")
			}
			if r.URL.Path == "/wide" {
				w.Header().Add("Set-Cookie", "idp="+strings.Repeat("x", 2500)+"; Path=/")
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
	idp := startLifecycleIDP(t, nil)
	oldKey, newKey := []byte("01234567890123456789012345678901"), []byte("abcdefghijklmnopqrstuvwxyz123456")
	old := idp.replica(t, time.Hour, oldKey)
	prepared := idp.replica(t, time.Hour, oldKey, newKey)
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
	if res := lifecycleRequest(prepared, http.MethodGet, "/account", next); res.Code != http.StatusNoContent {
		t.Fatal("a prepared replica must read the new writer's cookie during rollout")
	}
}

func TestAddingAndSwitchingSlotsKeepsTheCookieDeadline(t *testing.T) {
	idp := startLifecycleIDP(t, nil)
	cfg := secureTestConfig()
	cfg.LogoutPathPrefix = "/logout"
	h, err := New(idp.url, cfg)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1800000000, 0)
	h.now = func() time.Time { return now }
	first := issuedCookie(t, lifecycleRequest(h, http.MethodGet, "/login?authuser=new", nil))

	now = now.Add(10 * time.Minute)
	second := issuedCookie(t, lifecycleRequest(h, http.MethodGet, "/login?authuser=new", first))
	if !second.Expires.Equal(first.Expires) || second.MaxAge != 50*60 {
		t.Fatal("adding a slot changed the original deadline")
	}
	now = now.Add(10 * time.Minute)
	switched := issuedCookie(t, lifecycleRequest(h, http.MethodGet, "/account?authuser=0", second))
	if !switched.Expires.Equal(first.Expires) || switched.MaxAge != 40*60 {
		t.Fatal("switching accounts changed the original deadline")
	}

	remaining := issuedCookie(t, lifecycleRequest(h, http.MethodGet, "/logout?authuser=1", switched))
	last := lifecycleRequest(h, http.MethodGet, "/logout?authuser=0", remaining)
	cookies := last.Result().Cookies()
	if last.Code != http.StatusNoContent || len(cookies) != 1 || cookies[0].MaxAge >= 0 {
		t.Fatal("logging out the last slot did not clear the cookie")
	}
	now = now.Add(5 * time.Minute)
	fresh := issuedCookie(t, lifecycleRequest(h, http.MethodGet, "/login?authuser=new", nil))
	if !fresh.Expires.Equal(now.Add(cfg.SessionTTL)) || !fresh.Expires.After(first.Expires) {
		t.Fatal("the first login after logout did not start a fresh deadline")
	}
}

func TestExpiredAndRetiredCookiesAreClearedBeforeRouting(t *testing.T) {
	idp := startLifecycleIDP(t, nil)
	key := []byte("01234567890123456789012345678901")
	long := idp.replica(t, time.Hour, key)
	short := idp.replica(t, 2*time.Second, key)
	retired := idp.replica(t, time.Hour, []byte("abcdefghijklmnopqrstuvwxyz123456"))
	now := time.Unix(1800000000, 0)
	for _, h := range []*Handler{long, short, retired} {
		h.now = func() time.Time { return now }
	}
	longCookie := issuedCookie(t, lifecycleRequest(long, http.MethodGet, "/login", nil))
	shortCookie := issuedCookie(t, lifecycleRequest(short, http.MethodGet, "/login", nil))
	// Send the cookies explicitly at the boundary, without a browser jar.
	now = shortCookie.Expires
	before := idp.calls.Load()
	for _, tc := range []struct {
		name   string
		proxy  *Handler
		cookie *http.Cookie
	}{
		{"expired", long, shortCookie},
		{"retired key", retired, longCookie},
		{"shorter local TTL", short, longCookie},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost} {
				res := lifecycleRequest(tc.proxy, method, "/account?view=list", tc.cookie)
				cookies := res.Result().Cookies()
				if len(cookies) != 1 || cookies[0].Name != tc.cookie.Name || cookies[0].Value != "" ||
					cookies[0].MaxAge >= 0 || !cookies[0].Expires.Before(now) ||
					cookies[0].Path != "/" || cookies[0].Domain != "" || !cookies[0].HttpOnly ||
					!cookies[0].Secure || cookies[0].SameSite != http.SameSiteLaxMode ||
					res.Header().Get("Cache-Control") != "no-store" {
					t.Fatalf("%s did not safely clear the cookie", method)
				}
				wantStatus, wantLocation := http.StatusSeeOther, "?authuser=new&view=list"
				if method == http.MethodPost {
					wantStatus, wantLocation = http.StatusBadRequest, ""
				}
				if res.Code != wantStatus || res.Header().Get("Location") != wantLocation {
					t.Fatalf("%s recovery returned status %d or wrong location", method, res.Code)
				}
			}
		})
	}
	if idp.calls.Load() != before {
		t.Fatal("a rejected cookie reached the IdP")
	}
}

func TestCookieAndSlotLimitsKeepTheLastGoodCookie(t *testing.T) {
	idp := startLifecycleIDP(t, nil)
	proxy := idp.replica(t, time.Hour, []byte("01234567890123456789012345678901"))
	first := issuedCookie(t, lifecycleRequest(proxy, http.MethodGet, "/login", nil))
	res := lifecycleRequest(proxy, http.MethodGet, "/large", first)
	if res.Code != http.StatusBadGateway || len(res.Header().Values("Set-Cookie")) != 0 ||
		res.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("an oversized update should fail without replacing the cookie")
	}
	if check := lifecycleRequest(proxy, http.MethodGet, "/account", first); check.Code != http.StatusNoContent {
		t.Fatal("the previous account no longer works")
	}
	full := issuedCookie(t, lifecycleRequest(proxy, http.MethodGet, "/login?authuser=new", first))
	before := idp.calls.Load()
	res = lifecycleRequest(proxy, http.MethodGet, "/login?authuser=new", full)
	if res.Code != http.StatusBadRequest || idp.calls.Load() != before || len(res.Header().Values("Set-Cookie")) != 0 {
		t.Fatal("a full cookie should stop a new login before it reaches the IdP")
	}
}

func TestCookieHeaderLimitKeepsTheLastGoodCookie(t *testing.T) {
	idp := startLifecycleIDP(t, nil)
	cfg := secureTestConfig()
	cfg.SessionCookieName = strings.Repeat("s", 800)
	h, err := New(idp.url, cfg)
	if err != nil {
		t.Fatal(err)
	}
	login := lifecycleRequest(h, http.MethodGet, "/login", nil)
	cookies := login.Result().Cookies()
	if login.Code != http.StatusNoContent || len(cookies) != 1 || cookies[0].Name != cfg.SessionCookieName {
		t.Fatal("expected a session cookie after login")
	}
	first := cookies[0]
	update := lifecycleRequest(h, http.MethodGet, "/wide", first)
	if update.Code != http.StatusBadGateway || len(update.Header().Values("Set-Cookie")) != 0 ||
		update.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("oversized session header must fail without writing a cookie, got %d", update.Code)
	}
	if check := lifecycleRequest(h, http.MethodGet, "/account", first); check.Code != http.StatusNoContent {
		t.Fatal("the last good cookie no longer routes the account")
	}
}

func TestRotationRejectsAmbiguousSessionCookies(t *testing.T) {
	idp := startLifecycleIDP(t, nil)
	oldKey, newKey := []byte("01234567890123456789012345678901"), []byte("abcdefghijklmnopqrstuvwxyz123456")
	old := idp.replica(t, time.Hour, oldKey)
	overlap := idp.replica(t, time.Hour, newKey, oldKey)
	first := issuedCookie(t, lifecycleRequest(old, http.MethodGet, "/login", nil))
	second := issuedCookie(t, lifecycleRequest(overlap, http.MethodGet, "/login", nil))
	request := httptest.NewRequest(http.MethodGet, "/account", nil)
	request.AddCookie(first)
	request.AddCookie(second)
	before := idp.calls.Load()
	response := httptest.NewRecorder()
	overlap.ServeHTTP(response, request)
	cookies := response.Result().Cookies()
	if response.Code != http.StatusBadRequest || response.Header().Get("Location") != "" ||
		response.Header().Get("Cache-Control") != "no-store" || idp.calls.Load() != before ||
		len(cookies) != 1 || cookies[0].Name != first.Name || cookies[0].MaxAge >= 0 {
		t.Fatal("duplicate session cookies should be cleared without routing either one")
	}
}

func TestCachePolicyForSessionResponses(t *testing.T) {
	idp := startLifecycleIDP(t, nil)
	proxy := idp.replica(t, time.Hour, secureTestConfig().CookieKeys...)
	login := lifecycleRequest(proxy, http.MethodGet, "/login?authuser=new", nil)
	cookie := issuedCookie(t, login)
	account := lifecycleRequest(proxy, http.MethodGet, "/account", cookie)
	if account.Code != http.StatusNoContent || account.Header().Get("Set-Cookie") != "" {
		t.Fatal("expected a read-only session response")
	}
	for _, res := range []*httptest.ResponseRecorder{login, account} {
		if res.Header().Get("Cache-Control") != "no-store" {
			t.Error("session responses must not be stored")
		}
	}
	start := lifecycleRequest(proxy, http.MethodGet, "/start?authuser=new", nil)
	if cookies := start.Result().Cookies(); len(cookies) != 1 || cookies[0].Name != "login_state" {
		t.Fatal("expected the IdP login transaction cookie to be forwarded")
	}
	if start.Header().Get("Cache-Control") != "no-store" {
		t.Error("a response that sets a login transaction cookie must not be stored")
	}
	public := lifecycleRequest(proxy, http.MethodGet, "/public", nil)
	if public.Code != http.StatusNoContent || public.Header().Get("Cache-Control") != "public, max-age=600" {
		t.Error("anonymous responses should keep the upstream cache policy")
	}
}

func TestRefreshAtDeadlineDoesNotOverwriteBrowserCookie(t *testing.T) {
	var clock atomic.Int64
	clock.Store(1800000000)
	idp := startLifecycleIDP(t, func() { clock.Add(1) })
	h := idp.replica(t, time.Second, secureTestConfig().CookieKeys...)
	h.now = func() time.Time { return time.Unix(clock.Load(), 0) }
	first := issuedCookie(t, lifecycleRequest(h, http.MethodGet, "/login", nil))
	res := lifecycleRequest(h, http.MethodPost, "/refresh", first)
	if res.Code != http.StatusConflict || res.Header().Get("Cache-Control") != "no-store" ||
		res.Header().Get("Location") != "" || len(res.Header().Values("Set-Cookie")) != 0 {
		t.Fatal("a late refresh must not replace or delete a newer browser session")
	}
	if idp.calls.Load() != 2 {
		t.Fatal("expected one login and one refresh at the IdP")
	}
}

func TestRefreshUnderShorterPolicyWritesOnlyTheRemainingLifetime(t *testing.T) {
	idp := startLifecycleIDP(t, nil)
	start := time.Unix(1800000000, 0)
	writer := idp.replica(t, time.Hour, secureTestConfig().CookieKeys...)
	writer.now = func() time.Time { return start }
	first := issuedCookie(t, lifecycleRequest(writer, http.MethodGet, "/login", nil))
	reader := idp.replica(t, time.Minute, secureTestConfig().CookieKeys...)
	reader.now = func() time.Time { return start.Add(55 * time.Second) }
	last := issuedCookie(t, lifecycleRequest(reader, http.MethodGet, "/refresh", first))
	if !last.Expires.Equal(start.Add(time.Minute)) || last.MaxAge != 5 {
		t.Fatal("refresh did not keep the shorter deadline and remaining cookie age")
	}
	writer.now = func() time.Time { return start.Add(time.Minute) }
	if res := lifecycleRequest(writer, http.MethodGet, "/account", last); res.Code != http.StatusSeeOther {
		t.Fatal("the sealed deadline must survive a longer local policy")
	}
}

func TestReplicaBehindIssuerWaitsWithoutDeletingCookie(t *testing.T) {
	idp := startLifecycleIDP(t, nil)
	start := time.Unix(1800000000, 0)
	h := idp.replica(t, time.Hour, secureTestConfig().CookieKeys...)
	now := start
	h.now = func() time.Time { return now }
	first := issuedCookie(t, lifecycleRequest(h, http.MethodGet, "/login", nil))
	// Five seconds is the largest difference treated as transient.
	for _, skew := range []time.Duration{5 * time.Second, time.Nanosecond} {
		now = start.Add(-skew)
		for _, path := range []string{"/account", "/sessions"} {
			res := lifecycleRequest(h, http.MethodGet, path, first)
			if res.Code != http.StatusServiceUnavailable || len(res.Header().Values("Set-Cookie")) != 0 ||
				res.Header().Get("Cache-Control") != "no-store" || res.Header().Get("Retry-After") == "" {
				t.Fatalf("clock lag on %s should preserve the cookie and ask the client to wait", path)
			}
		}
	}
	if idp.calls.Load() != 1 {
		t.Fatal("a session was routed before its issue time")
	}
	now = start
	if res := lifecycleRequest(h, http.MethodGet, "/account", first); res.Code != http.StatusNoContent {
		t.Fatal("the same cookie should work once the replica clock catches up")
	}
	now = start.Add(-6 * time.Second)
	res := lifecycleRequest(h, http.MethodGet, "/account", first)
	if cookies := res.Result().Cookies(); res.Code != http.StatusSeeOther || len(cookies) != 1 || cookies[0].MaxAge >= 0 {
		t.Fatal("a clock difference outside the recovery window should clear the invalid cookie")
	}
}
