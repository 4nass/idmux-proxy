package assurance_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

const (
	replicaCount      = 3
	browserCount      = 12
	sessionCookieName = "IDMUX_SESSION"
	idpCookieName     = "fixture_identity"
)

type testEdge struct {
	server *httptest.Server
	hits   [replicaCount]atomic.Uint64
}

func startEdge(tb testing.TB, upstream *url.URL) *testEdge {
	tb.Helper()
	var key [32]byte
	_, _ = rand.Read(key[:])
	var routes [replicaCount]*httputil.ReverseProxy
	for i := range routes {
		target := startReplicaProcess(tb, upstream, key[:])
		routes[i] = &httputil.ReverseProxy{
			Rewrite: func(r *httputil.ProxyRequest) {
				r.SetURL(target)
			},
			ErrorLog: log.New(io.Discard, "", 0),
		}
	}
	edge := &testEdge{}
	var next atomic.Uint64
	edge.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := (next.Add(1) - 1) % replicaCount
		edge.hits[i].Add(1)
		routes[i].ServeHTTP(w, r)
	}))
	// Requests are checked by the client. Ignore TLS noise from idle connections at teardown.
	edge.server.Config.ErrorLog = log.New(io.Discard, "", 0)
	edge.server.StartTLS()
	tb.Cleanup(edge.server.Close)
	return edge
}

func serverURL(tb testing.TB, raw string) *url.URL {
	tb.Helper()
	target, err := url.Parse(raw)
	if err != nil {
		tb.Fatal(err)
	}
	return target
}

func (edge *testEdge) client(tb testing.TB) *http.Client {
	tb.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		tb.Fatal(err)
	}
	return &http.Client{
		Transport: edge.server.Client().Transport,
		Jar:       jar,
		Timeout:   10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func fixtureIDP(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	actor, actorErr := strconv.Atoi(query.Get("actor"))
	slot, slotErr := strconv.Atoi(query.Get("slot"))
	target := query.Get("authuser")
	if actorErr != nil || actor < 0 || actor >= browserCount || slotErr != nil ||
		slot < 0 || slot > 1 || len(r.CookiesNamed(sessionCookieName)) != 0 {
		http.Error(w, "unexpected fixture request", http.StatusBadRequest)
		return
	}
	identity := fmt.Sprintf("account-%d-%d", actor, slot)
	expected := identity
	if query.Get("renewed") == "1" {
		expected += "-renewed"
	}
	native := r.CookiesNamed(idpCookieName)
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/login" && target == "new" && len(native) == 0:
		setIdentity(w, identity)
	case len(native) == 1 && native[0].Value == expected && target == strconv.Itoa(slot):
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/account":
		case r.Method == http.MethodPost && r.URL.Path == "/refresh":
			setIdentity(w, identity+"-renewed")
		case r.Method == http.MethodGet && r.URL.Path == "/logout":
			w.WriteHeader(http.StatusNoContent)
			return
		default:
			http.Error(w, "unexpected fixture route", http.StatusNotFound)
			return
		}
	default:
		http.Error(w, "unexpected fixture session", http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, identity)
}

func setIdentity(w http.ResponseWriter, value string) {
	http.SetCookie(w, &http.Cookie{
		Name: idpCookieName, Value: value, Path: "/",
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

type reply struct {
	status int
	header http.Header
	body   string
}

func readReply(ctx context.Context, client *http.Client, method, address string, cookie *http.Cookie) (reply, error) {
	req, err := http.NewRequestWithContext(ctx, method, address, nil)
	if err != nil {
		return reply{}, err
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	res, err := client.Do(req)
	if err != nil {
		return reply{}, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	return reply{status: res.StatusCode, header: res.Header, body: string(body)}, err
}

func fetch(tb testing.TB, client *http.Client, method, address string) reply {
	tb.Helper()
	got, err := readReply(tb.Context(), client, method, address, nil)
	if err != nil {
		tb.Fatal(err)
	}
	for _, cookie := range (&http.Response{Header: got.header}).Cookies() {
		if cookie.Name == idpCookieName {
			tb.Fatal("native identity cookie reached the browser")
		}
	}
	return got
}

func assertSessionReply(tb testing.TB, got reply, status int, body string) {
	tb.Helper()
	if got.status != status || got.body != body || got.header.Get("Cache-Control") != "no-store" {
		tb.Fatalf("unexpected session response: status=%d, cache policy=%q, expected status=%d",
			got.status, got.header.Get("Cache-Control"), status)
	}
}

func startOrigin(t *testing.T, address string) (*http.Server, string) {
	t.Helper()
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", address)
	if err != nil {
		t.Fatal(err)
	}
	origin := &http.Server{Handler: http.HandlerFunc(fixtureIDP), ReadHeaderTimeout: 2 * time.Second}
	done := make(chan error, 1)
	go func() { done <- origin.Serve(listener) }()
	t.Cleanup(func() {
		_ = origin.Close()
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("fixture server stopped: %v", err)
		}
	})
	return origin, listener.Addr().String()
}

func journeyURL(base, route string, actor, slot int, selector string) string {
	return fmt.Sprintf("%s/%s?actor=%d&slot=%d&authuser=%s", base, route, actor, slot, selector)
}

func TestIdPRestartKeepsTheBrowserSession(t *testing.T) {
	origin, address := startOrigin(t, "127.0.0.1:0")
	edge := startEdge(t, serverURL(t, "http://"+address))
	client := edge.client(t)
	login := journeyURL(edge.server.URL, "login", 0, 0, "new")
	account := journeyURL(edge.server.URL, "account", 0, 0, "0")
	assertSessionReply(t, fetch(t, client, http.MethodGet, login), http.StatusOK, "account-0-0")

	if err := origin.Close(); err != nil {
		t.Fatal(err)
	}
	for range replicaCount {
		unavailable := fetch(t, client, http.MethodGet, account)
		assertSessionReply(t, unavailable, http.StatusBadGateway, "upstream request failed\n")
		if unavailable.header.Get("Set-Cookie") != "" {
			t.Fatal("an unavailable IdP changed the browser cookie")
		}
	}

	startOrigin(t, address)
	for range replicaCount {
		assertSessionReply(t, fetch(t, client, http.MethodGet, account), http.StatusOK, "account-0-0")
	}
}

func TestConcurrentJourneysKeepBrowserSessionsSeparate(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(fixtureIDP))
	t.Cleanup(origin.Close)
	edge := startEdge(t, serverURL(t, origin.URL))

	t.Run("clients", func(t *testing.T) {
		for actor := range browserCount {
			t.Run(fmt.Sprint(actor), func(t *testing.T) {
				t.Parallel()
				client := edge.client(t)
				address := func(route string, slot int, selector string) string {
					return journeyURL(edge.server.URL, route, actor, slot, selector)
				}
				name := func(slot int) string { return fmt.Sprintf("account-%d-%d", actor, slot) }
				for slot := range 2 {
					assertSessionReply(t, fetch(t, client, http.MethodGet, address("login", slot, "new")), http.StatusOK, name(slot))
				}
				assertSessionReply(t, fetch(t, client, http.MethodGet, address("account", 0, "0")), http.StatusOK, name(0))
				assertSessionReply(t, fetch(t, client, http.MethodGet, address("account", 1, "1")), http.StatusOK, name(1))
				assertSessionReply(t, fetch(t, client, http.MethodPost, address("refresh", 1, "1")), http.StatusOK, name(1))
				assertSessionReply(t, fetch(t, client, http.MethodGet, address("account", 1, "1")+"&renewed=1"), http.StatusOK, name(1))
				assertSessionReply(t, fetch(t, client, http.MethodGet, address("logout", 1, "1")+"&renewed=1"), http.StatusNoContent, "")
				assertSessionReply(t, fetch(t, client, http.MethodGet, address("account", 0, "0")), http.StatusOK, name(0))

				list := fetch(t, client, http.MethodGet, edge.server.URL+"/__idmux/sessions")
				var retained struct {
					Sessions []struct {
						Index int `json:"index"`
					} `json:"sessions"`
				}
				if list.status != http.StatusOK || list.header.Get("Cache-Control") != "no-store" ||
					json.Unmarshal([]byte(list.body), &retained) != nil ||
					len(retained.Sessions) != 1 || retained.Sessions[0].Index != 0 {
					t.Fatal("targeted logout did not preserve exactly the other slot")
				}
			})
		}
	})
	for i := range edge.hits {
		if edge.hits[i].Load() == 0 {
			t.Errorf("replica %d did not serve any traffic", i)
		}
	}
}
