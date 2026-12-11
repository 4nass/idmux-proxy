package proxy

import (
	"net/url"
	"strings"
	"testing"
	"time"

	configpkg "github.com/4nass/idmux-proxy/internal/config"
)

func TestNewRejectsUnsafeSecurityConfiguration(t *testing.T) {
	validURL, err := url.Parse("https://idp.example.test")
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name     string
		upstream *url.URL
		config   Config
	}{
		{
			name:     "unsupported upstream scheme",
			upstream: &url.URL{Scheme: "ftp", Host: "idp.example.test"},
			config:   secureTestConfig(),
		},
		{
			name:     "upstream credentials",
			upstream: &url.URL{Scheme: "https", Host: "idp.example.test", User: url.UserPassword("user", "secret")},
			config:   secureTestConfig(),
		},
		{
			name:     "invalid IdP cookie name",
			upstream: validURL,
			config: func() Config {
				config := secureTestConfig()
				config.IDPCookieName = "idp=invalid"
				return config
			}(),
		},
		{
			name:     "session cookie name cannot fit in a deletion header",
			upstream: validURL,
			config: func() Config {
				config := secureTestConfig()
				config.SessionCookieName = strings.Repeat("s", 4096)
				return config
			}(),
		},
		{
			name:     "invalid SameSite value",
			upstream: validURL,
			config: func() Config {
				config := secureTestConfig()
				config.CookieSameSite = "unsafe"
				return config
			}(),
		},
		{
			name:     "insecure SameSite none",
			upstream: validURL,
			config: func() Config {
				config := secureTestConfig()
				config.CookieSecure = false
				config.CookieSameSite = "none"
				return config
			}(),
		},
		{
			name:     "upstream timeout over maximum",
			upstream: validURL,
			config: func() Config {
				config := secureTestConfig()
				config.UpstreamTimeout = configpkg.MaxUpstreamTimeout + time.Second
				return config
			}(),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := New(test.upstream, test.config); err == nil {
				t.Fatal("expected configuration to be rejected")
			}
		})
	}
}

func TestNewNormalizesDefaultSameSite(t *testing.T) {
	upstream, err := url.Parse("https://idp.example.test")
	if err != nil {
		t.Fatal(err)
	}
	config := secureTestConfig()
	config.CookieSameSite = ""

	handler, err := New(upstream, config)
	if err != nil {
		t.Fatalf("create handler: %v", err)
	}
	if handler.cfg.CookieSameSite != "lax" {
		t.Fatalf("expected lax default, got %q", handler.cfg.CookieSameSite)
	}
}

func TestNewRejectsUnsupportedSessionLimits(t *testing.T) {
	upstream := &url.URL{Scheme: "https", Host: "idp.example.test"}
	for _, tc := range []struct {
		ttl   time.Duration
		slots int
	}{
		{time.Millisecond, 8},
		{1500 * time.Millisecond, 8},
		{time.Hour, 33},
	} {
		cfg := secureTestConfig()
		cfg.SessionTTL, cfg.MaxSessions = tc.ttl, tc.slots
		if _, err := New(upstream, cfg); err == nil {
			t.Errorf("accepted TTL %v and %d slots", tc.ttl, tc.slots)
		}
	}
}

func secureTestConfig() Config {
	return Config{
		IDPCookieName:       "idp",
		SessionCookieName:   "IDMUX_SESSION",
		CookieKeys:          [][]byte{[]byte("01234567890123456789012345678901")},
		CookieSecure:        true,
		CookieSameSite:      "lax",
		SessionTTL:          time.Hour,
		MaxSessions:         2,
		UpstreamTimeout:     configpkg.DefaultUpstreamTimeout,
		MaxRequestBodyBytes: configpkg.DefaultMaxRequestBodyBytes,
	}
}
