package proxy

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/http"
)

type requestLogKey struct{}

type requestLogFields struct {
	id   string
	path string
}

func requestLogFrom(ctx context.Context) requestLogFields {
	value, _ := ctx.Value(requestLogKey{}).(requestLogFields)
	return value
}

func newRequestID() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(value[:]), nil
}

func safeMethod(method string) string {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut,
		http.MethodPatch, http.MethodDelete, http.MethodOptions, http.MethodConnect, http.MethodTrace:
		return method
	default:
		return "OTHER"
	}
}

func safeLogPath(r *http.Request, cfg Config) string {
	if r == nil || r.URL == nil {
		return "/"
	}
	if route := controlRoute(r.URL.Path, cfg.ControlPathPrefix); route != "" {
		return "/__idmux" + route
	}
	if isLogoutPath(r.URL.Path, cfg.LogoutPathPrefix) {
		return "/logout"
	}
	return "/"
}

type observedResponseWriter struct {
	http.ResponseWriter
	status           int
	wroteFinalHeader bool
	requestID        string
}

func (w *observedResponseWriter) WriteHeader(status int) {
	if w.wroteFinalHeader {
		return
	}
	header := w.Header()
	header.Set("X-Request-ID", w.requestID)
	if status >= 100 && status < 200 && status != http.StatusSwitchingProtocols {
		// Informational responses do not go through ModifyResponse.
		header.Del("Set-Cookie")
		header.Del("Clear-Site-Data")
		removeSensitiveResponseHeaders(header)
		w.ResponseWriter.WriteHeader(status)
		return
	}
	w.status, w.wroteFinalHeader = status, true
	w.ResponseWriter.WriteHeader(status)
}

func (w *observedResponseWriter) Write(data []byte) (int, error) {
	if !w.wroteFinalHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(data)
}

func (w *observedResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *observedResponseWriter) Flush() {
	_ = w.FlushError()
}

func (w *observedResponseWriter) FlushError() error {
	if !w.wroteFinalHeader {
		w.WriteHeader(http.StatusOK)
	}
	return http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *observedResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, buffered, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err == nil && !w.wroteFinalHeader {
		w.status, w.wroteFinalHeader = http.StatusSwitchingProtocols, true
	}
	return conn, buffered, err
}

func (w *observedResponseWriter) Push(target string, options *http.PushOptions) error {
	pusher, ok := w.ResponseWriter.(http.Pusher)
	if !ok {
		return http.ErrNotSupported
	}
	return pusher.Push(target, options)
}

func (h *Handler) logUpstreamBodyError(r *http.Request, status int) {
	fields := requestLogFrom(r.Context())
	h.logger.Error("upstream response body could not be read",
		"event", "upstream_body_error",
		"request_id", fields.id,
		"path", fields.path,
		"status", status)
}
