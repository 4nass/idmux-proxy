package assurance_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

var latencyBounds = [...]time.Duration{
	125 * time.Microsecond, 250 * time.Microsecond, 500 * time.Microsecond,
	time.Millisecond, 2 * time.Millisecond, 4 * time.Millisecond,
	8 * time.Millisecond, 16 * time.Millisecond, 32 * time.Millisecond,
	64 * time.Millisecond, 128 * time.Millisecond, 256 * time.Millisecond,
}

func BenchmarkReplicaRouting(b *testing.B) {
	origin := httptest.NewServer(http.HandlerFunc(fixtureIDP))
	b.Cleanup(origin.Close)
	edge := startEdge(b, serverURL(b, origin.URL))
	client := edge.client(b)
	login := journeyURL(edge.server.URL, "login", 0, 0, "new")
	account := journeyURL(edge.server.URL, "account", 0, 0, "0")
	assertSessionReply(b, fetch(b, client, http.MethodGet, login), http.StatusOK, "account-0-0")
	cookies := client.Jar.Cookies(serverURL(b, account))
	if len(cookies) != 1 || cookies[0].Name != sessionCookieName {
		b.Fatal("expected exactly one composite cookie in the benchmark")
	}
	client.Jar = nil

	var failures atomic.Int64
	var samples [len(latencyBounds) + 1]atomic.Int64
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(worker *testing.PB) {
		for worker.Next() {
			start := time.Now()
			if !readAccount(b.Context(), client, account, cookies[0]) {
				failures.Add(1)
			}
			elapsed := time.Since(start)
			i := 0
			for i < len(latencyBounds) && elapsed > latencyBounds[i] {
				i++
			}
			samples[i].Add(1)
		}
	})
	b.StopTimer()
	if failed := failures.Load(); failed != 0 {
		b.Fatalf("%d of %d account requests failed", failed, b.N)
	}
	b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "req/s")
	for _, quantile := range []int64{95, 99} {
		rank := (int64(b.N)*quantile + 99) / 100
		var count int64
		for i, bound := range latencyBounds {
			count += samples[i].Load()
			if count >= rank {
				b.ReportMetric(float64(bound.Microseconds()), fmt.Sprintf("p%d-upper-us", quantile))
				break
			}
		}
	}
	b.ReportMetric(float64(samples[len(latencyBounds)].Load())/float64(b.N), "over256ms/op")
}

func readAccount(ctx context.Context, client *http.Client, address string, cookie *http.Cookie) bool {
	got, err := readReply(ctx, client, http.MethodGet, address, cookie)
	return err == nil && got.status == http.StatusOK && got.body == "account-0-0" &&
		got.header.Get("Cache-Control") == "no-store" && got.header.Get("Set-Cookie") == ""
}
