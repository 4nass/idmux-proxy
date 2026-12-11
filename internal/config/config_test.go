package config

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoadUsesPrefixedEnvironmentAndPreviousKeys(t *testing.T) {
	active := []byte("01234567890123456789012345678901")
	previous := []byte("abcdefghijklmnopqrstuvwxyz123456")
	t.Setenv("IDMUX_ENV", "production")
	t.Setenv("IDMUX_UPSTREAM_URL", "https://idp.example.test")
	t.Setenv("IDMUX_ENCRYPTION_KEY", base64.StdEncoding.EncodeToString(active))
	t.Setenv("IDMUX_ENCRYPTION_KEY_FILE", "")
	t.Setenv("IDMUX_ENCRYPTION_KEY_PREVIOUS", base64.StdEncoding.EncodeToString(previous))
	t.Setenv("IDMUX_COOKIE_SECURE", "true")
	t.Setenv("IDMUX_MAX_REQUEST_BODY_BYTES", "")
	t.Setenv("IDMUX_UPSTREAM_TIMEOUT", "")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if cfg.ListenAddr != ":9000" || cfg.SessionCookieName != "IDMUX_SESSION" || len(cfg.CookieKeys) != 2 {
		t.Fatal("unexpected listen address, cookie name, or key count")
	}
	if !bytes.Equal(cfg.CookieKeys[0], active) || !bytes.Equal(cfg.CookieKeys[1], previous) {
		t.Fatal("the active encryption key must come before the read keys")
	}
	if cfg.MaxRequestBodyBytes != DefaultMaxRequestBodyBytes {
		t.Fatalf("MaxRequestBodyBytes=%d, want=%d", cfg.MaxRequestBodyBytes, DefaultMaxRequestBodyBytes)
	}
	if cfg.UpstreamTimeout != DefaultUpstreamTimeout {
		t.Fatalf("UpstreamTimeout=%s, want=%s", cfg.UpstreamTimeout, DefaultUpstreamTimeout)
	}
}

func TestLoadRejectsInvalidUpstreamTimeout(t *testing.T) {
	for _, value := range []string{"0", "500ms", "invalid", "5m1s"} {
		t.Run(value, func(t *testing.T) {
			setValidConfigEnvironment(t)
			t.Setenv("IDMUX_UPSTREAM_TIMEOUT", value)
			if _, err := Load(); err == nil {
				t.Fatalf("Load accepted invalid upstream timeout %q", value)
			}
		})
	}
}

func TestLoadAcceptsConfiguredUpstreamTimeout(t *testing.T) {
	setValidConfigEnvironment(t)
	t.Setenv("IDMUX_UPSTREAM_TIMEOUT", "2m")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if cfg.UpstreamTimeout != 2*time.Minute {
		t.Fatalf("UpstreamTimeout=%s, want=2m0s", cfg.UpstreamTimeout)
	}
}

func TestLoadRejectsInvalidRequestBodyLimit(t *testing.T) {
	for _, value := range []string{"0", "-1", "invalid", "1073741825", "9223372036854775808"} {
		t.Run(value, func(t *testing.T) {
			setValidConfigEnvironment(t)
			t.Setenv("IDMUX_MAX_REQUEST_BODY_BYTES", value)
			if _, err := Load(); err == nil {
				t.Fatalf("Load accepted invalid request body limit %q", value)
			}
		})
	}
}

func TestLoadAcceptsConfiguredRequestBodyLimit(t *testing.T) {
	setValidConfigEnvironment(t)
	t.Setenv("IDMUX_MAX_REQUEST_BODY_BYTES", "16777216")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if cfg.MaxRequestBodyBytes != 16<<20 {
		t.Fatalf("MaxRequestBodyBytes=%d, want=%d", cfg.MaxRequestBodyBytes, 16<<20)
	}
}

func TestLoadChecksSessionLimits(t *testing.T) {
	for _, tc := range []struct {
		ttl   string
		slots string
		ok    bool
	}{
		{"1s", "1", true},
		{"12h", "32", true},
		{"500ms", "8", false},
		{"1500ms", "8", false},
		{"12h", "0", false},
		{"12h", "33", false},
	} {
		t.Run(tc.ttl+"-"+tc.slots, func(t *testing.T) {
			setValidConfigEnvironment(t)
			t.Setenv("IDMUX_SESSION_TTL", tc.ttl)
			t.Setenv("IDMUX_MAX_SESSIONS", tc.slots)
			if _, err := Load(); (err == nil) != tc.ok {
				t.Fatalf("unexpected result for TTL %s and %s slots: %v", tc.ttl, tc.slots, err)
			}
		})
	}
}

func TestReadKeysFromFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "idmux-key")
	key := base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901"))
	if err := os.WriteFile(path, []byte(key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("IDMUX_ENCRYPTION_KEY", "")
	t.Setenv("IDMUX_ENCRYPTION_KEY_FILE", path)
	t.Setenv("IDMUX_SECRET_KEY", "")
	t.Setenv("IDMUX_ENCRYPTION_KEY_PREVIOUS", "")

	keys, err := readKeys()
	if err != nil {
		t.Fatalf("read keys: %v", err)
	}
	if len(keys) != 1 || string(keys[0]) != "01234567890123456789012345678901" {
		t.Fatalf("unexpected keys: count=%d", len(keys))
	}
}

func TestReadKeysRejectsEnvironmentAndFileTogether(t *testing.T) {
	t.Setenv("IDMUX_ENCRYPTION_KEY", "not-logged")
	t.Setenv("IDMUX_ENCRYPTION_KEY_FILE", filepath.Join(t.TempDir(), "key"))
	if _, err := readKeys(); err == nil {
		t.Fatal("expected conflicting key sources to be rejected")
	}
}

func setValidConfigEnvironment(t *testing.T) {
	t.Helper()
	t.Setenv("IDMUX_ENV", "production")
	t.Setenv("IDMUX_UPSTREAM_URL", "https://idp.example.test")
	t.Setenv("IDMUX_ENCRYPTION_KEY", base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901")))
	t.Setenv("IDMUX_ENCRYPTION_KEY_FILE", "")
	t.Setenv("IDMUX_COOKIE_SECURE", "true")
	t.Setenv("IDMUX_COOKIE_SAMESITE", "lax")
	t.Setenv("IDMUX_SESSION_TTL", "12h")
	t.Setenv("IDMUX_MAX_SESSIONS", "8")
	t.Setenv("IDMUX_ENCRYPTION_KEY_PREVIOUS", "")
	t.Setenv("IDMUX_MAX_REQUEST_BODY_BYTES", "")
	t.Setenv("IDMUX_UPSTREAM_TIMEOUT", "")
}

func TestLoadRejectsInsecureProduction(t *testing.T) {
	t.Setenv("IDMUX_ENV", "production")
	t.Setenv("IDMUX_UPSTREAM_URL", "https://idp.example.test")
	t.Setenv("IDMUX_ENCRYPTION_KEY", base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901")))
	t.Setenv("IDMUX_ENCRYPTION_KEY_FILE", "")
	t.Setenv("IDMUX_COOKIE_SECURE", "false")
	if _, err := Load(); err == nil {
		t.Fatal("expected insecure production configuration to be rejected")
	}
}

func TestLoadRejectsHTTPUpstreamInProduction(t *testing.T) {
	setValidConfigEnvironment(t)
	t.Setenv("IDMUX_UPSTREAM_URL", "http://idp.example.test")
	if _, err := Load(); err == nil {
		t.Fatal("expected production HTTP upstream to be rejected")
	}
}

func TestLoadAllowsHTTPUpstreamInDevelopment(t *testing.T) {
	setValidConfigEnvironment(t)
	t.Setenv("IDMUX_ENV", "development")
	t.Setenv("IDMUX_UPSTREAM_URL", "http://idp.example.test")
	t.Setenv("IDMUX_COOKIE_SECURE", "false")

	if _, err := Load(); err != nil {
		t.Fatalf("load development config: %v", err)
	}
}

func TestLoadDoesNotUseLegacyEnvironmentNames(t *testing.T) {
	for _, name := range []string{
		"UPSTREAM_URL",
		"COOKIE_KEY_BASE64",
		"IDP_COOKIE_NAME",
	} {
		_ = os.Unsetenv(name)
	}
	t.Setenv("IDMUX_UPSTREAM_URL", "")
	if _, err := Load(); err == nil {
		t.Fatal("expected missing prefixed upstream configuration to fail")
	}
}
