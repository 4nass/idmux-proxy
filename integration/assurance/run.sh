#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/../.."

go mod verify
test -z "$(gofmt -l ./integration/assurance)"
go test -race -count=3 -parallel=8 -timeout=90s ./internal/proxy ./integration/assurance

fuzz() {
  go test "$1" -run '^$' -fuzz "^$2$" -fuzztime=2s -parallel=2 -timeout=90s
}

# These fuzz targets run only in memory. They do not open a network connection.
fuzz ./internal/session FuzzSealerOpenDoesNotPanic
fuzz ./internal/session FuzzStateValidateDoesNotPanic
fuzz ./internal/session FuzzResolveTargetDoesNotPanic
fuzz ./internal/proxy FuzzParseSetCookieDoesNotPanic
fuzz ./internal/proxy FuzzResponseBoundaryHeaders

go test -run '^$' -bench '^BenchmarkReplicaRouting$' -benchtime=2s -cpu=1,4 -benchmem ./integration/assurance
