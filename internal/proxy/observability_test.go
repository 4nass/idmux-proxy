package proxy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestObservabilityRedactsSecretsAndTracksProxyBehavior(t *testing.T) {
	const (
		querySecret = "private-query-secret"
		idpSecret   = "private-idp-session" // #nosec G101 -- Synthetic marker for the redaction test.
		cookieKey   = "01234567890123456789012345678901"
	)
	upstreamRequestIDs := make(chan string, 6)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestID := r.Header.Get("X-Request-ID")
		upstreamRequestIDs <- requestID
		w.Header().Set("X-Request-ID", "upstream-id")
		if requestID == "" || requestID == "attacker-id" {
			t.Error("upstream did not receive a generated request ID")
		}
		switch r.URL.Path {
		case "/login":
			http.SetCookie(w, &http.Cookie{
				Name: "idp", Value: idpSecret, Path: "/", Secure: true,
				HttpOnly: true, SameSite: http.SameSiteLaxMode,
			})
		case "/error":
			http.Error(w, "upstream failed", http.StatusServiceUnavailable)
		case "/malformed-error":
			w.Header().Add("Set-Cookie", "idp")
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer upstream.Close()
	upstreamURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	cfg := secureTestConfig()
	cfg.CookieKeys = [][]byte{[]byte(cookieKey)}
	cfg.MaxSessions = 1
	cfg.LogoutPathPrefix = "/logout"
	cfg.ControlPathPrefix = "/__idmux"
	cfg.Logger = slog.New(slog.NewJSONHandler(&logs, nil))
	handler, err := New(upstreamURL, cfg)
	if err != nil {
		t.Fatal(err)
	}
	completed := make(chan struct{}, 8)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r)
		completed <- struct{}{}
	}))
	defer server.Close()
	client := &http.Client{
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	nextUpstreamID := func() string {
		t.Helper()
		select {
		case id := <-upstreamRequestIDs:
			return id
		default:
			t.Fatal("proxy did not contact the upstream")
			return ""
		}
	}

	login := observeRequest(t, client, server.URL+"/login?code="+querySecret, nil, "attacker-id")
	<-completed
	if login.StatusCode != http.StatusOK {
		t.Fatalf("login status %d", login.StatusCode)
	}
	var composite *http.Cookie
	for _, cookie := range login.Cookies() {
		if cookie.Name == "IDMUX_SESSION" {
			composite = cookie
		}
		if cookie.Name == "idp" {
			t.Fatal("native identity cookie reached the browser")
		}
	}
	if composite == nil || login.Header.Get("X-Request-ID") == "attacker-id" {
		t.Fatal("proxy did not issue a composite cookie and a new request ID")
	}
	if nextUpstreamID() != login.Header.Get("X-Request-ID") {
		t.Fatal("the browser response and upstream log cannot be correlated")
	}

	for _, test := range []struct {
		target string
		status int
	}{
		{server.URL + "/account?token=" + querySecret, http.StatusOK},
		{server.URL + "/account?authuser=invalid", http.StatusOK},
		{server.URL + "/error?access_token=" + querySecret, http.StatusServiceUnavailable},
		{server.URL + "/malformed-error?access_token=" + querySecret, http.StatusBadGateway},
		{server.URL + "/fallback?authuser=7", http.StatusOK},
		{server.URL + "/logout?authuser=new", http.StatusOK},
	} {
		var cookie *http.Cookie
		if strings.Contains(test.target, "/account?") {
			cookie = composite
		}
		response := observeRequest(t, client, test.target, cookie, "attacker-id")
		<-completed
		if response.StatusCode != test.status {
			t.Errorf("%s status = %d, want %d", test.target, response.StatusCode, test.status)
		}
		lastID := nextUpstreamID()
		if response.Header.Get("X-Request-ID") != lastID {
			t.Fatal("the browser response and upstream log cannot be correlated")
		}
	}
	rejected := observeRequest(t, client, server.URL+"/login?authuser=new", composite, "attacker-id")
	<-completed
	if rejected.StatusCode != http.StatusBadRequest {
		t.Errorf("session limit response status = %d, want 400", rejected.StatusCode)
	}

	invalid := &http.Cookie{
		Name: "IDMUX_SESSION", Value: "private-cookie-secret", Path: "/",
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	}
	invalidResponse := observeRequest(t, client, server.URL+"/invalid?code="+querySecret, invalid, "attacker-id")
	<-completed
	if invalidResponse.StatusCode != http.StatusSeeOther {
		t.Errorf("invalid cookie recovery status = %d", invalidResponse.StatusCode)
	}

	metricsResponse, err := client.Get(server.URL + "/__idmux/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer metricsResponse.Body.Close()
	var metrics bytes.Buffer
	if _, err := metrics.ReadFrom(metricsResponse.Body); err != nil {
		t.Fatal(err)
	}
	<-completed
	if metricsResponse.StatusCode != http.StatusOK {
		t.Fatalf("metrics status %d", metricsResponse.StatusCode)
	}
	for _, name := range []string{
		"idmux_request_duration_seconds_sum ",
		"idmux_upstream_duration_seconds_sum ",
	} {
		if !strings.Contains(metrics.String(), name) {
			t.Errorf("metrics are missing %q", name)
		}
	}
	for _, line := range strings.Split(metrics.String(), "\n") {
		if strings.Contains(line, "{") && !strings.Contains(line, "_bucket{le=") {
			t.Errorf("metric has an unexpected label: %q", line)
		}
	}
	for name, want := range map[string]uint64{
		"idmux_requests_total":                  9,
		"idmux_request_duration_seconds_count":  9,
		"idmux_upstream_requests_total":         7,
		"idmux_upstream_errors_total":           2,
		"idmux_upstream_duration_seconds_count": 7,
		"idmux_fallback_total":                  5,
		"idmux_invalid_cookies_total":           1,
		"idmux_logout_total":                    1,
	} {
		if got := metricValue(t, metrics.String(), name); got != want {
			t.Errorf("%s = %d, want %d", name, got, want)
		}
	}
	for _, secret := range []string{querySecret, idpSecret, cookieKey, "private-cookie-secret", "attacker-id"} {
		if strings.Contains(logs.String(), secret) || strings.Contains(metrics.String(), secret) {
			t.Errorf("sensitive value leaked to logs or metrics: %q", secret)
		}
	}
	for _, outcome := range []string{"fallback", "rejected"} {
		if !strings.Contains(logs.String(), `"routing_outcome":"`+outcome+`"`) {
			t.Errorf("missing routing outcome %q", outcome)
		}
	}
}

func TestMetricsEndpointAllowsOnlyGet(t *testing.T) {
	handler := newBoundaryTestHandler(t, mustObservabilityUpstream(t))
	request := httptest.NewRequest(http.MethodPost, "http://proxy.test/control/metrics", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusMethodNotAllowed || response.Header().Get("Allow") != http.MethodGet {
		t.Fatalf("metrics endpoint accepted a non-GET request: status=%d allow=%q", response.Code, response.Header().Get("Allow"))
	}
	if len(response.Header().Get("X-Request-ID")) != 32 {
		t.Fatal("request ID missing")
	}
}

func TestMetricsEndpointRejectsRepeatedOriginHeaders(t *testing.T) {
	handler := newBoundaryTestHandler(t, mustObservabilityUpstream(t))
	for _, header := range []string{"Origin", "Referer"} {
		request := httptest.NewRequest(http.MethodGet, "http://proxy.test/control/metrics", nil)
		request.Header.Add(header, "https://app.example.test")
		request.Header.Add(header, "https://app.example.test")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusForbidden || response.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("repeated %s: want 403 with no-store, got %d with %q", header, response.Code, response.Header().Get("Cache-Control"))
		}
	}
}

func TestSessionListInvalidCookieLogIsRedacted(t *testing.T) {
	const querySecret = "private-session-query"
	const cookieSecret = "private-session-cookie"
	var logs bytes.Buffer
	handler := newBoundaryTestHandler(t, mustObservabilityUpstream(t))
	handler.logger = slog.New(slog.NewJSONHandler(&logs, nil))
	request := httptest.NewRequest(http.MethodGet, "http://proxy.test/control/sessions?token="+querySecret, nil)
	request.AddCookie(&http.Cookie{
		Name: "IDMUX_SESSION", Value: cookieSecret, Path: "/",
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("invalid cookie recovery status = %d", response.Code)
	}
	requestID := response.Header().Get("X-Request-ID")
	if len(requestID) != 32 {
		t.Fatalf("invalid control request ID %q", requestID)
	}
	for _, secret := range []string{querySecret, cookieSecret} {
		if strings.Contains(logs.String(), secret) {
			t.Fatalf("invalid-cookie control log exposed %q", secret)
		}
	}
	for _, field := range []string{
		`"event":"invalid_cookie"`,
		`"path":"/__idmux/sessions"`,
		`"status":303`,
		`"duration_ms"`,
		requestID,
	} {
		if !strings.Contains(logs.String(), field) {
			t.Errorf("control log is missing %q", field)
		}
	}
}

func TestObservedWriterRecordsFinalStatusAfterInformationalResponse(t *testing.T) {
	response := httptest.NewRecorder()
	observed := &observedResponseWriter{ResponseWriter: response, status: http.StatusOK}
	observed.WriteHeader(http.StatusEarlyHints)
	observed.WriteHeader(http.StatusNoContent)
	if observed.status != http.StatusNoContent {
		t.Fatalf("final status = %d, want %d", observed.status, http.StatusNoContent)
	}

	upgrade := &observedResponseWriter{ResponseWriter: httptest.NewRecorder(), status: http.StatusOK}
	upgrade.WriteHeader(http.StatusSwitchingProtocols)
	upgrade.WriteHeader(http.StatusOK)
	if upgrade.status != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade status = %d, want %d", upgrade.status, http.StatusSwitchingProtocols)
	}
}

func metricValue(t *testing.T, exposition, name string) uint64 {
	t.Helper()
	for _, line := range strings.Split(exposition, "\n") {
		if value, ok := strings.CutPrefix(line, name+" "); ok {
			var result uint64
			if _, err := fmt.Sscan(value, &result); err != nil {
				t.Fatal(err)
			}
			return result
		}
	}
	t.Fatalf("metric %q is missing", name)
	return 0
}

func observeRequest(t *testing.T, client *http.Client, target string, cookie *http.Cookie, requestID string) *http.Response {
	t.Helper()
	request, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("X-Request-ID", requestID)
	if cookie != nil {
		request.AddCookie(cookie)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = response.Body.Close() })
	ids := response.Header.Values("X-Request-ID")
	if len(ids) != 1 || len(ids[0]) != 32 {
		t.Errorf("expected one safe correlation ID, got %q", ids)
	}
	return response
}

func TestUpstreamBodyReadFailureIsCounted(t *testing.T) {
	var standardLogs bytes.Buffer
	previousOutput := log.Writer()
	log.SetOutput(&standardLogs)
	t.Cleanup(func() { log.SetOutput(previousOutput) })
	for _, status := range []int{http.StatusOK, http.StatusServiceUnavailable} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Length", "20")
				w.WriteHeader(status)
				_, _ = io.WriteString(w, "short body")
			}))
			defer upstream.Close()
			upstreamURL, err := url.Parse(upstream.URL)
			if err != nil {
				t.Fatal(err)
			}
			upstreamURL.Path = "/tenant"
			handler := newBoundaryTestHandler(t, upstreamURL)
			var logs bytes.Buffer
			handler.logger = slog.New(slog.NewJSONHandler(&logs, nil))
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "http://proxy.test/logout", nil))
			if response.Code != status {
				t.Errorf("response status = %d, want %d", response.Code, status)
			}
			if got := handler.metrics.upstreamErrors.Load(); got != 1 {
				t.Errorf("upstream errors = %d, want 1", got)
			}
			id := response.Header().Get("X-Request-ID")
			if !strings.Contains(logs.String(), `"event":"upstream_body_error","request_id":"`+id+`","path":"/logout"`) {
				t.Error("body error log is missing its event, request ID, or original route category")
			}
			if strings.Contains(logs.String(), "unexpected EOF") {
				t.Error("raw transport error appeared in logs")
			}
		})
	}
	if strings.Contains(standardLogs.String(), "unexpected EOF") {
		t.Error("raw transport error appeared in standard logs")
	}
}

func TestRequestIDAfterEarlyHintsAndUpstreamFailure(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Request-ID", "upstream-id")
		w.Header().Set("Link", "</style.css>; rel=preload; as=style")
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Del("Link")
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	upstreamURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	handler := newBoundaryTestHandler(t, upstreamURL)
	handler.proxy.ModifyResponse = func(*http.Response) error { return errors.New("synthetic response processing error") }
	server := httptest.NewServer(handler)
	defer server.Close()
	var hints http.Header
	trace := &httptrace.ClientTrace{Got1xxResponse: func(status int, header textproto.MIMEHeader) error {
		if status == http.StatusEarlyHints {
			hints = http.Header(header).Clone()
		}
		return nil
	}}
	request, err := http.NewRequestWithContext(httptrace.WithClientTrace(t.Context(), trace), http.MethodGet, server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", response.StatusCode)
	}
	ids := response.Header.Values("X-Request-ID")
	if len(ids) != 1 || len(ids[0]) != 32 {
		t.Fatalf("expected one generated request ID on the final response, got %q", ids)
	}
	if got := hints.Values("X-Request-ID"); len(got) != 1 || got[0] != ids[0] {
		t.Errorf("early hints request ID = %q, want the final response ID", got)
	}
	if hints.Get("Link") == "" {
		t.Error("early hints did not preserve the Link header")
	}
}

func TestUpgradeLogsSwitchingProtocols(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, buffered, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		if _, err := buffered.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: example\r\n\r\n"); err != nil {
			t.Error(err)
		}
		if err := buffered.Flush(); err != nil {
			t.Error(err)
		}
	}))
	defer upstream.Close()
	upstreamURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	handler := newBoundaryTestHandler(t, upstreamURL)
	handler.logger = slog.New(slog.NewJSONHandler(&logs, nil))
	completed := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(completed)
		handler.ServeHTTP(w, r)
	}))
	defer server.Close()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Connection", "Upgrade")
	request.Header.Set("Upgrade", "example")
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	select {
	case <-completed:
	case <-time.After(5 * time.Second):
		t.Fatal("proxy did not finish the upgraded request")
	}
	if response.StatusCode != http.StatusSwitchingProtocols || !strings.Contains(logs.String(), `"status":101`) {
		t.Errorf("want a 101 response and completion log; response = %d, logs = %s", response.StatusCode, logs.String())
	}
	ids := response.Header.Values("X-Request-ID")
	if len(ids) != 1 || len(ids[0]) != 32 || !strings.Contains(logs.String(), ids[0]) {
		t.Errorf("expected one generated request ID matching the log, got %q", ids)
	}
}

func TestObservabilityLogsUseSafeRouteAndRequestMetadata(t *testing.T) {
	var logs bytes.Buffer
	handler := newBoundaryTestHandler(t, mustObservabilityUpstream(t))
	handler.logger = slog.New(slog.NewJSONHandler(&logs, nil))
	request := httptest.NewRequest(http.MethodGet, "http://proxy.test/user/private-id?token=private-query", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if strings.Contains(logs.String(), "private-id") || strings.Contains(logs.String(), "private-query") {
		t.Fatal("request path or query secret appeared in logs")
	}
	if !strings.Contains(logs.String(), `"status":200`) || !strings.Contains(logs.String(), `"duration_ms"`) {
		t.Fatalf("request completion log is missing status or duration: %s", logs.String())
	}
	if got := fmt.Sprint(response.Code); got != "200" {
		t.Fatalf("request status %s", got)
	}
}

func TestSafeLogPathUsesFixedCategories(t *testing.T) {
	cfg := Config{
		ControlPathPrefix: "/control/private-prefix",
		LogoutPathPrefix:  "/protocol/openid-connect/logout",
	}
	for _, test := range []struct {
		path string
		want string
	}{
		{"/control/private-prefix/metrics", "/__idmux/metrics"},
		{"/protocol/openid-connect/logout/private-user", "/logout"},
		{"/users/private-user", "/"},
	} {
		request := httptest.NewRequest(http.MethodGet, "http://proxy.test"+test.path, nil)
		if got := safeLogPath(request, cfg); got != test.want {
			t.Errorf("safeLogPath(%q) = %q, want %q", test.path, got, test.want)
		}
	}
}

func mustObservabilityUpstream(t *testing.T) *url.URL {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)
	parsed, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}
