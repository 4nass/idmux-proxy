package config

import (
	"bytes"
	"encoding/base64"
	"os"
	"testing"
)

func TestLoadUsesPrefixedEnvironmentAndPreviousKeys(t *testing.T) {
	active := []byte("01234567890123456789012345678901")
	previous := []byte("abcdefghijklmnopqrstuvwxyz123456")
	t.Setenv("IDMUX_ENV", "production")
	t.Setenv("IDMUX_UPSTREAM_URL", "https://idp.example.test")
	t.Setenv("IDMUX_ENCRYPTION_KEY", base64.StdEncoding.EncodeToString(active))
	t.Setenv("IDMUX_ENCRYPTION_KEY_PREVIOUS", base64.StdEncoding.EncodeToString(previous))
	t.Setenv("IDMUX_COOKIE_SECURE", "true")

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
}

func TestLoadRejectsInsecureProduction(t *testing.T) {
	t.Setenv("IDMUX_ENV", "production")
	t.Setenv("IDMUX_UPSTREAM_URL", "https://idp.example.test")
	t.Setenv("IDMUX_ENCRYPTION_KEY", base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901")))
	t.Setenv("IDMUX_COOKIE_SECURE", "false")
	if _, err := Load(); err == nil {
		t.Fatal("expected insecure production configuration to be rejected")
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
