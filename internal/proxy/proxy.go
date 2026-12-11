package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"mime"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/4nass/idmux-proxy/internal/config"
	"github.com/4nass/idmux-proxy/internal/session"
)

type Config struct {
	IDPCookieName       string
	SessionCookieName   string
	CookieKeys          [][]byte
	CookieSecure        bool
	CookieSameSite      string
	SessionTTL          time.Duration
	MaxSessions         int
	MaxRequestBodyBytes int64
	UpstreamTimeout     time.Duration
	LogoutPathPrefix    string
	FreshLoginPath      string
	LoginStartPath      string
	ControlPathPrefix   string
	TrustedOrigins      []string
	Logger              *slog.Logger
}

type Handler struct {
	cfg     Config
	sealer  *session.Sealer
	proxy   *httputil.ReverseProxy
	logger  *slog.Logger
	metrics *proxyMetrics
	now     func() time.Time
}

// Limit the full Set-Cookie value, including the cookie's name and attributes.
const maxSessionCookieHeaderBytes = 4096

var (
	errExpiredInFlight        = errors.New("session expired during the upstream request")
	errMultipleSessionCookies = errors.New("more than one session cookie")
)

type requestState struct {
	state             session.State
	target            session.Target
	logout            bool
	changed           bool
	queuedFrame       bool
	dropClientCookies bool
	upstreamError     bool
}

type requestStateKey struct{}

func New(upstream *url.URL, cfg Config) (*Handler, error) {
	if upstream == nil || upstream.Host == "" || (upstream.Scheme != "http" && upstream.Scheme != "https") {
		return nil, errors.New("upstream URL must be an http or https URL with a host")
	}
	if upstream.User != nil {
		return nil, errors.New("upstream URL credentials are not allowed")
	}
	if cfg.IDPCookieName == "" || cfg.SessionCookieName == "" {
		return nil, errors.New("cookie names are required")
	}
	if cfg.IDPCookieName == cfg.SessionCookieName {
		return nil, errors.New("IdP and composite cookie names must be different")
	}
	if strings.ContainsAny(cfg.IDPCookieName, " ;,\t\r\n") || strings.ContainsAny(cfg.SessionCookieName, " ;,\t\r\n") {
		return nil, errors.New("cookie names contain invalid characters")
	}
	if !validCookieName(cfg.IDPCookieName) || !validCookieName(cfg.SessionCookieName) {
		return nil, errors.New("cookie names contain invalid characters")
	}
	sameSite := strings.ToLower(strings.TrimSpace(cfg.CookieSameSite))
	if sameSite == "" {
		sameSite = "lax"
	}
	switch sameSite {
	case "lax", "strict", "none":
	default:
		return nil, errors.New("cookie SameSite must be lax, strict, or none")
	}
	if sameSite == "none" && !cfg.CookieSecure {
		return nil, errors.New("cookie SameSite=none requires secure cookies")
	}
	cfg.CookieSameSite = sameSite
	if cfg.LoginStartPath != "" && (cfg.FreshLoginPath == "" || cfg.FreshLoginPath == cfg.LoginStartPath) {
		return nil, errors.New("login queue needs separate authorization and form paths")
	}
	for _, path := range []string{cfg.FreshLoginPath, cfg.LoginStartPath} {
		if path == "" {
			continue
		}
		parsed, err := url.ParseRequestURI(path)
		if err != nil || !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") ||
			parsed.Path != path || parsed.EscapedPath() != path {
			return nil, errors.New("login paths must be absolute URL paths without encoding or a query")
		}
	}
	if err := session.ValidateLimits(cfg.SessionTTL, cfg.MaxSessions); err != nil {
		return nil, err
	}
	if cfg.UpstreamTimeout == 0 {
		cfg.UpstreamTimeout = config.DefaultUpstreamTimeout
	}
	if cfg.UpstreamTimeout < config.MinUpstreamTimeout || cfg.UpstreamTimeout > config.MaxUpstreamTimeout {
		return nil, errors.New("upstream timeout must be between 1 second and 5 minutes")
	}
	if cfg.MaxRequestBodyBytes == 0 {
		cfg.MaxRequestBodyBytes = config.DefaultMaxRequestBodyBytes
	}
	if cfg.MaxRequestBodyBytes < 1 || cfg.MaxRequestBodyBytes > config.MaxRequestBodyBytes {
		return nil, errors.New("maximum request body size must be between 1 byte and 1 GiB")
	}
	sealer, err := session.NewSealer(cfg.CookieKeys...)
	if err != nil {
		return nil, err
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	h := &Handler{cfg: cfg, sealer: sealer, logger: logger, metrics: &proxyMetrics{}, now: time.Now}
	if len(h.expireCookie().String()) > maxSessionCookieHeaderBytes {
		return nil, errors.New("session cookie name is too long to clear the cookie")
	}
	// ReverseProxy may put raw transport error text in its own logs. Only
	// emit the safe, request-scoped events below and in the measured transport.
	reverseProxy := &httputil.ReverseProxy{ErrorLog: log.New(io.Discard, "", 0)}
	reverseProxy.Rewrite = func(proxyRequest *httputil.ProxyRequest) {
		proxyRequest.SetURL(upstream)
		req := proxyRequest.Out
		value, _ := req.Context().Value(requestStateKey{}).(*requestState)
		if value == nil {
			return
		}
		clientCookies := req.Cookies()
		if value.dropClientCookies {
			// An abandoned login may have left an IdP transaction cookie.
			clientCookies = nil
		}
		forwardCookies := make([]string, 0, len(clientCookies)+1)
		for _, cookie := range clientCookies {
			if cookie.Name == h.cfg.IDPCookieName || cookie.Name == h.cfg.SessionCookieName {
				continue
			}
			forwardCookies = append(forwardCookies, cookie.Name+"="+cookie.Value)
		}
		if !value.target.New {
			if entry, ok := value.state.Entry(value.target.Index); ok {
				forwardCookies = append(forwardCookies, h.cfg.IDPCookieName+"="+entry.IDPSessionID)
			}
		}
		if len(forwardCookies) == 0 {
			req.Header.Del("Cookie")
		} else {
			req.Header.Set("Cookie", strings.Join(forwardCookies, "; "))
		}
		req.Header.Set("X-Request-ID", requestLogFrom(req.Context()).id)
		canonicalizeRoutingQuery(req.URL, value.target)
		removeSensitiveBoundaryHeaders(req.Header)
	}
	reverseProxy.Transport = measuredTransport{
		next: http.DefaultTransport, metrics: h.metrics, onBodyReadError: h.logUpstreamBodyError,
	}
	reverseProxy.ModifyResponse = h.modifyResponse
	reverseProxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		if errors.Is(err, errExpiredInFlight) {
			writeSafeError(w, http.StatusConflict, "session expired during this request")
			return
		}
		if errors.Is(err, session.ErrCookieNotYetValid) {
			writeSafeError(w, http.StatusServiceUnavailable, "session clock is not ready")
			return
		}
		var maxBytesError *http.MaxBytesError
		if errors.As(err, &maxBytesError) {
			writeSafeError(w, http.StatusRequestEntityTooLarge, "request body is too large")
			return
		}
		recordUpstreamError(r, h.metrics)
		fields := requestLogFrom(r.Context())
		h.logger.Error("upstream request failed",
			"event", "upstream_error",
			"request_id", fields.id,
			"path", fields.path,
			"status", http.StatusBadGateway)
		writeSafeError(w, http.StatusBadGateway, "upstream request failed")
	}
	h.proxy = reverseProxy
	return h, nil
}

func validCookieName(name string) bool {
	return (&http.Cookie{
		Name:     name,
		Value:    "v",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	}).Valid() == nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	requestID, err := newRequestID()
	if err != nil {
		writeSafeError(w, http.StatusInternalServerError, "request could not be processed")
		return
	}
	started := time.Now()
	observed := &observedResponseWriter{ResponseWriter: w, status: http.StatusOK, requestID: requestID}
	fields := requestLogFields{id: requestID, path: safeLogPath(r, h.cfg)}
	r = r.WithContext(context.WithValue(r.Context(), requestLogKey{}, fields))
	logoutRequest := isLogoutPath(r.URL.Path, h.cfg.LogoutPathPrefix)
	if logoutRequest {
		h.metrics.logouts.Add(1)
	}
	var targetIndex *int
	var routingOutcome string
	defer func() {
		duration := time.Since(started)
		h.metrics.requests.Add(1)
		h.metrics.requestDuration.observe(duration)
		attributes := []any{
			"event", "request_completed",
			"request_id", requestID,
			"method", safeMethod(r.Method),
			"path", fields.path,
			"status", observed.status,
			"duration_ms", duration.Milliseconds(),
		}
		if targetIndex != nil {
			attributes = append(attributes, "session_index", *targetIndex)
		}
		if routingOutcome != "" {
			attributes = append(attributes, "routing_outcome", routingOutcome)
		}
		h.logger.Info("request completed", attributes...)
	}()
	if r.ContentLength > h.cfg.MaxRequestBodyBytes {
		writeSafeError(observed, http.StatusRequestEntityTooLarge, "request body is too large")
		return
	}
	r.Body = http.MaxBytesReader(observed, r.Body, h.cfg.MaxRequestBodyBytes)
	if h.serveControl(observed, r) {
		return
	}

	state, err := h.readState(r)
	if err != nil {
		h.cookieErrorResponse(observed, r, err)
		return
	}

	target, fallback, routingErr := h.resolveTarget(r, state, logoutRequest)
	if fallback {
		h.metrics.fallbacks.Add(1)
		routingOutcome = "fallback"
	}
	if routingErr != nil || validateTarget(target, state, h.cfg.MaxSessions) != nil {
		routingOutcome = "rejected"
		writeSafeError(observed, http.StatusBadRequest, "invalid session target")
		return
	}
	if !target.New {
		index := target.Index
		targetIndex = &index
	}

	start := h.loginStart(r)
	if start && queueNavigation(r) {
		writeLoginQueue(observed, h.cfg.FreshLoginPath, targetSelector(target))
		return
	}
	frame := h.cfg.LoginStartPath != "" && loginFrame(r) &&
		((start && queueAuthorization(r)) || (h.freshLoginForm(r) && r.URL.Query().Get("authuser") != ""))

	request := &requestState{
		queuedFrame:       frame,
		dropClientCookies: frame && start && target.New,
		state:             state,
		target:            target,
		logout:            logoutRequest,
	}
	if !logoutRequest && !target.New && state.ActiveIndex != target.Index {
		request.state.ActiveIndex = target.Index
		request.changed = true
	}

	requestContext, cancel := context.WithTimeout(r.Context(), h.cfg.UpstreamTimeout)
	defer cancel()
	requestContext = context.WithValue(requestContext, requestStateKey{}, request)
	h.proxy.ServeHTTP(observed, r.Clone(requestContext))
}

func (h *Handler) freshLoginForm(r *http.Request) bool {
	return h.cfg.FreshLoginPath != "" && r.Method == http.MethodPost && r.URL.Path == h.cfg.FreshLoginPath
}

func (h *Handler) resolveTarget(r *http.Request, state session.State, logout bool) (session.Target, bool, error) {
	freshForm := h.freshLoginForm(r)
	if freshForm || logout {
		// Choose the default only when the caller omitted both selectors.
		missing := session.Target{}
		switch {
		case freshForm || state.ActiveCount() == 0:
			missing = session.Target{New: true, Index: -1}
		case state.ActiveCount() > 1:
			missing = session.Target{Index: -1} // Logout needs an explicit account.
		}
		target, err := session.ResolveTargetWithDefault(r, missing)
		if err == nil && logout && target.New && state.ActiveCount() > 0 {
			return session.Target{}, false, errors.New("logout requires an existing session")
		}
		return target, false, err
	}

	target, err := session.ResolveTarget(r)
	if err != nil {
		fields := requestLogFrom(r.Context())
		h.logger.Warn("invalid session routing input", "event", "invalid_routing_input", "request_id", fields.id, "path", fields.path)
		if h.loginStart(r) {
			return session.Target{}, false, err
		}
		target = session.Target{Index: 0}
	}
	target, fallback := fallbackTarget(target, state)
	return target, fallback || err != nil, nil
}

func (h *Handler) readState(r *http.Request) (session.State, error) {
	cookies := r.CookiesNamed(h.cfg.SessionCookieName)
	if len(cookies) == 0 {
		return session.NewState(), nil
	}
	if len(cookies) != 1 {
		h.metrics.invalidCookies.Add(1)
		return session.State{}, errMultipleSessionCookies
	}
	state, err := h.sealer.Open(cookies[0].Value, h.cfg.MaxSessions, h.cfg.SessionTTL, h.now())
	if err != nil && !errors.Is(err, session.ErrCookieNotYetValid) {
		h.metrics.invalidCookies.Add(1)
	}
	return state, err
}

func fallbackTarget(target session.Target, state session.State) (session.Target, bool) {
	if target.New {
		return target, false
	}
	if _, ok := state.Entry(target.Index); ok {
		return target, false
	}
	if _, ok := state.Entry(0); ok {
		return session.Target{Index: 0}, true
	}
	return session.Target{New: true, Index: -1}, true
}

func validateTarget(target session.Target, state session.State, maxSessions int) error {
	if target.New {
		if state.ActiveCount() >= maxSessions {
			return errors.New("maximum session count reached; log out one session first")
		}
		return nil
	}
	if _, ok := state.Entry(target.Index); !ok {
		return errors.New("requested session does not exist")
	}
	return nil
}

func (h *Handler) modifyResponse(response *http.Response) error {
	if response.Request == nil {
		return errors.New("upstream response has no request")
	}
	if response.StatusCode == http.StatusSwitchingProtocols {
		// ReverseProxy writes upgrades directly to the hijacked connection.
		response.Header.Set("X-Request-ID", requestLogFrom(response.Request.Context()).id)
	}
	request, _ := response.Request.Context().Value(requestStateKey{}).(*requestState)
	if request == nil {
		return nil
	}
	state := request.state.Clone()
	changed := request.changed
	if request.logout && !request.target.New && response.StatusCode == http.StatusNoContent {
		changed = state.Remove(request.target.Index) || changed
	}

	outgoing := make([]string, 0, len(response.Header.Values("Set-Cookie"))+1)
	for _, raw := range response.Header.Values("Set-Cookie") {
		name := rawCookieName(raw)
		if name == h.cfg.SessionCookieName {
			changed = true
			continue
		}
		if name != h.cfg.IDPCookieName {
			outgoing = append(outgoing, raw)
			continue
		}

		parsed, ok := parseSetCookie(raw)
		if !ok {
			return errors.New("upstream returned an invalid IdP Set-Cookie header")
		}
		if request.logout {
			if !request.target.New && isDeletionCookie(parsed) && logoutCanClearSlot(response) {
				changed = state.Remove(request.target.Index) || changed
			}
			continue
		}
		changed = true
		if isDeletionCookie(parsed) {
			if !request.target.New {
				state.Remove(request.target.Index)
			}
			continue
		}
		if request.target.New {
			if _, err := state.Add(parsed.Value, h.cfg.MaxSessions); err != nil {
				return fmt.Errorf("store new IdP session: %w", err)
			}
			request.target = session.Target{Index: state.ActiveIndex}
			continue
		}
		if err := state.Upsert(request.target.Index, parsed.Value, h.cfg.MaxSessions); err != nil {
			return fmt.Errorf("store IdP session: %w", err)
		}
	}

	removeSensitiveResponseHeaders(response.Header)
	if changed || !request.target.New || len(outgoing) > 0 {
		response.Header.Set("Cache-Control", "no-store")
	}
	if containsCookiesDirective(response.Header.Values("Clear-Site-Data")) {
		response.Header.Del("Clear-Site-Data")
	}
	if changed {
		now := h.now()
		if state.ExpiresAt != 0 && state.ExpiresAt <= now.Unix() {
			// A newer login may already own this browser cookie.
			return errExpiredInFlight
		}
		if state.ActiveCount() == 0 {
			outgoing = append(outgoing, h.expireCookie().String())
		} else {
			if state.IssuedAt == 0 {
				state.IssuedAt = now.Unix()
				state.ExpiresAt = now.Add(h.cfg.SessionTTL).Unix()
			}
			value, err := h.sealer.Seal(state, now)
			if err != nil {
				return fmt.Errorf("seal session state: %w", err)
			}
			cookie := h.sessionCookie(value, state.ExpiresAt, now).String()
			if len(cookie) > maxSessionCookieHeaderBytes {
				return errors.New("session cookie exceeds the Set-Cookie size limit")
			}
			outgoing = append(outgoing, cookie)
		}
	}
	response.Header.Del("Set-Cookie")
	for _, raw := range outgoing {
		response.Header.Add("Set-Cookie", raw)
	}
	if request.queuedFrame {
		frameRedirect(response)
	}
	return nil
}

func controlRoute(path, prefix string) string {
	if route, ok := strings.CutPrefix(path, strings.TrimRight(prefix, "/")); ok {
		switch route {
		case "/healthz", "/readyz", "/sessions", "/metrics":
			return route
		}
	}
	return ""
}

func (h *Handler) serveControl(w http.ResponseWriter, r *http.Request) bool {
	route := controlRoute(r.URL.Path, h.cfg.ControlPathPrefix)
	if route == "" {
		return false
	}
	if len(r.Header.Values("Origin")) > 1 || len(r.Header.Values("Referer")) > 1 {
		writeSafeError(w, http.StatusForbidden, "origin is not trusted")
		return true
	}
	switch route {
	case "/healthz", "/readyz":
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return true
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	case "/sessions":
		h.serveSessions(w, r)
	case "/metrics":
		h.serveMetrics(w, r)
	}
	return true
}

func (h *Handler) serveMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeSafeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	h.metrics.writePrometheus(w)
}

func (h *Handler) serveSessions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !h.allowedOrigin(r) {
		writeSafeError(w, http.StatusForbidden, "origin is not trusted")
		return
	}
	state, err := h.readState(r)
	if err != nil {
		h.cookieErrorResponse(w, r, err)
		return
	}
	type publicEntry struct {
		Index       int    `json:"index"`
		UserID      string `json:"user_id,omitempty"`
		DisplayName string `json:"display_name,omitempty"`
		CreatedAt   int64  `json:"created_at"`
	}
	response := struct {
		ActiveIndex int           `json:"active_index"`
		Sessions    []publicEntry `json:"sessions"`
	}{ActiveIndex: state.ActiveIndex, Sessions: make([]publicEntry, 0, state.ActiveCount())}
	for _, entry := range state.Sessions {
		if entry.IDPSessionID == "" {
			continue
		}
		response.Sessions = append(response.Sessions, publicEntry{
			Index:       entry.Index,
			UserID:      entry.UserID,
			DisplayName: entry.DisplayName,
			CreatedAt:   entry.CreatedAt,
		})
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(response)
}

func (h *Handler) allowedOrigin(r *http.Request) bool {
	for _, header := range []string{"Origin", "Referer"} {
		value := strings.TrimSpace(r.Header.Get(header))
		if value == "" {
			continue
		}
		parsed, err := url.Parse(value)
		if err != nil || parsed.Scheme == "" || parsed.Host == "" {
			return false
		}
		origin := parsed.Scheme + "://" + parsed.Host
		trustedOrigin := false
		for _, trusted := range h.cfg.TrustedOrigins {
			if strings.TrimRight(trusted, "/") == origin {
				trustedOrigin = true
				break
			}
		}
		if !trustedOrigin {
			return false
		}
	}
	return true
}

func (h *Handler) cookieErrorResponse(w http.ResponseWriter, r *http.Request, err error) {
	fields := requestLogFrom(r.Context())
	if errors.Is(err, session.ErrCookieNotYetValid) {
		h.logger.Warn("session clock is behind",
			"event", "session_clock_behind",
			"request_id", fields.id,
			"path", fields.path)
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			w.Header().Set("Retry-After", "1")
		}
		writeSafeError(w, http.StatusServiceUnavailable, "session clock is not ready")
		return
	}
	h.logger.Warn("invalid session cookie",
		"event", "invalid_cookie",
		"request_id", fields.id,
		"path", fields.path)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Add("Set-Cookie", h.expireCookie().String())
	if errors.Is(err, errMultipleSessionCookies) {
		http.Error(w, "more than one session cookie; clear the cookies for this site", http.StatusBadRequest)
		return
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		query := r.URL.Query()
		query.Set("authuser", "new")
		// A query-only reference keeps the original origin and path.
		w.Header().Set("Location", "?"+query.Encode())
		w.WriteHeader(http.StatusSeeOther)
		return
	}
	http.Error(w, "invalid session cookie", http.StatusBadRequest)
}

func (h *Handler) sessionCookie(value string, expiresAt int64, now time.Time) *http.Cookie {
	cookie := &http.Cookie{ // #nosec G124 -- CookieSecure is disabled only for development over plain HTTP; production config rejects it.
		Name:     h.cfg.SessionCookieName,
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Unix(expiresAt, 0).UTC(),
		MaxAge:   int(expiresAt - now.Unix()),
	}
	if !h.cfg.CookieSecure {
		cookie.Secure = false
	}
	cookie.SameSite = sameSite(h.cfg.CookieSameSite)
	return cookie
}

func (h *Handler) expireCookie() *http.Cookie {
	cookie := &http.Cookie{ // #nosec G124 -- CookieSecure is disabled only for development over plain HTTP; production config rejects it.
		Name:     h.cfg.SessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Unix(1, 0),
		MaxAge:   -1,
	}
	if !h.cfg.CookieSecure {
		cookie.Secure = false
	}
	cookie.SameSite = sameSite(h.cfg.CookieSameSite)
	return cookie
}

func sameSite(value string) http.SameSite {
	switch strings.ToLower(value) {
	case "strict":
		return http.SameSiteStrictMode
	case "none":
		return http.SameSiteNoneMode
	default:
		return http.SameSiteLaxMode
	}
}

func isLogoutPath(path, prefix string) bool {
	prefix = strings.TrimRight(prefix, "/")
	return prefix != "" && (path == prefix || strings.HasPrefix(path, prefix+"/"))
}

func rawCookieName(raw string) string {
	part, _, _ := strings.Cut(raw, "=")
	return strings.TrimSpace(part)
}

func parseSetCookie(raw string) (*http.Cookie, bool) {
	cookie, err := http.ParseSetCookie(raw)
	if err != nil || cookie.Name == "" || cookie.Valid() != nil {
		return nil, false
	}
	return cookie, true
}

func isDeletionCookie(cookie *http.Cookie) bool {
	return cookie.Value == "" || cookie.MaxAge < 0 || (!cookie.Expires.IsZero() && cookie.Expires.Before(time.Now()))
}

func logoutCanClearSlot(response *http.Response) bool {
	switch response.StatusCode {
	case http.StatusFound, http.StatusSeeOther:
		return response.Header.Get("Location") != ""
	case http.StatusOK:
		// An HTML response may still ask the user to confirm logout.
		mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
		return err == nil && (mediaType == "application/json" || mediaType == "text/plain")
	default:
		return false
	}
}

func containsCookiesDirective(values []string) bool {
	for _, value := range values {
		if strings.Contains(strings.ToLower(value), "cookies") {
			return true
		}
	}
	return false
}

func removeSensitiveResponseHeaders(header http.Header) {
	removeSensitiveBoundaryHeaders(header)
}

func removeSensitiveBoundaryHeaders(header http.Header) {
	for key := range header {
		lower := strings.ToLower(key)
		if lower == "x-auth-user-index" ||
			strings.HasPrefix(lower, "x-idmux-internal-") ||
			strings.HasPrefix(lower, "x-forwarded-") ||
			lower == "x-real-ip" ||
			lower == "forwarded" {
			delete(header, key)
		}
	}
}

func canonicalizeRoutingQuery(requestURL *url.URL, target session.Target) {
	query := requestURL.Query()
	query.Del("__idmux_login_frame")
	query.Set("authuser", targetSelector(target))
	requestURL.RawQuery = query.Encode()
}

func targetSelector(target session.Target) string {
	if target.New {
		return "new"
	}
	return strconv.Itoa(target.Index)
}

func writeSafeError(w http.ResponseWriter, status int, message string) {
	header := w.Header()
	header.Set("Cache-Control", "no-store")
	header.Del("Set-Cookie")
	removeSensitiveBoundaryHeaders(header)
	http.Error(w, message, status)
}
