package assurance_test

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/4nass/idmux-proxy/internal/proxy"
)

func startReplicaProcess(tb testing.TB, upstream *url.URL, key []byte) *url.URL {
	tb.Helper()
	binary, err := os.Executable()
	if err != nil {
		tb.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	tb.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, binary, "-test.run=^TestAssuranceReplicaProcess$") // #nosec G204 -- Start only the running test executable with a fixed test name.
	cmd.Env = append(os.Environ(),
		"IDMUX_ASSURANCE_REPLICA=1",
		"IDMUX_ASSURANCE_UPSTREAM="+upstream.String(),
		"IDMUX_ASSURANCE_COOKIE_KEY="+base64.StdEncoding.EncodeToString(key),
	)
	input, err := cmd.StdinPipe()
	if err != nil {
		tb.Fatal(err)
	}
	defer func() {
		if cmd.Process == nil {
			_ = input.Close()
		}
	}()
	output, err := cmd.StdoutPipe()
	if err != nil {
		tb.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		tb.Fatal(err)
	}

	address := make(chan string, 1)
	exited := make(chan error, 1)
	go func() {
		reader := bufio.NewReader(output)
		line, _ := reader.ReadString('\n')
		address <- line
		_, _ = io.Copy(io.Discard, reader)
		exited <- cmd.Wait()
	}()
	tb.Cleanup(func() {
		_ = input.Close()
		select {
		case err := <-exited:
			if err != nil {
				tb.Errorf("replica process failed: %v", err)
			}
		case <-time.After(5 * time.Second):
			cancel()
			<-exited
			tb.Error("replica process did not stop")
		}
	})
	select {
	case line := <-address:
		target := serverURL(tb, strings.TrimSpace(line))
		if !loopbackHTTP(target) {
			tb.Fatal("replica did not start a loopback HTTP listener")
		}
		return target
	case <-time.After(5 * time.Second):
		tb.Fatal("replica did not start in time")
		return nil
	}
}

func loopbackHTTP(target *url.URL) bool {
	ip := net.ParseIP(target.Hostname())
	return target.Scheme == "http" && ip.IsLoopback() && target.Port() != "" &&
		target.User == nil && target.Path == "" && target.RawQuery == "" && target.Fragment == ""
}

func TestAssuranceReplicaProcess(t *testing.T) {
	if os.Getenv("IDMUX_ASSURANCE_REPLICA") != "1" {
		t.Skip("only used by the local assurance fixture")
	}
	upstream := serverURL(t, os.Getenv("IDMUX_ASSURANCE_UPSTREAM"))
	if !loopbackHTTP(upstream) {
		t.Fatal("assurance requires a loopback HTTP IdP")
	}
	key, err := base64.StdEncoding.DecodeString(os.Getenv("IDMUX_ASSURANCE_COOKIE_KEY"))
	if err != nil {
		t.Fatal("invalid fixture cookie key encoding")
	}
	handler, err := proxy.New(upstream, proxy.Config{
		IDPCookieName: idpCookieName, SessionCookieName: sessionCookieName,
		CookieKeys: [][]byte{key}, CookieSecure: true, CookieSameSite: "lax",
		SessionTTL: time.Hour, MaxSessions: 2, LogoutPathPrefix: "/logout",
		ControlPathPrefix: "/__idmux", Logger: slog.New(slog.NewJSONHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	_, _ = fmt.Fprintln(os.Stdout, server.URL)
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		t.Fatal(err)
	}
}
