package session

import (
	"testing"
	"time"
)

func TestSealerRoundTripAndTamperRejection(t *testing.T) {
	sealer, err := NewSealer([]byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatalf("create sealer: %v", err)
	}
	state := cookieTestState()
	if _, err := state.Add("opaque-idp-session", 4); err != nil {
		t.Fatalf("add state: %v", err)
	}
	value, err := sealer.Seal(state, time.Now())
	if err != nil {
		t.Fatalf("seal state: %v", err)
	}
	opened, err := sealer.Open(value, 4, time.Hour, time.Now())
	if err != nil {
		t.Fatalf("open state: %v", err)
	}
	if opened.Sessions[0].IDPSessionID != "opaque-idp-session" {
		t.Fatalf("unexpected opened session: %+v", opened.Sessions)
	}
	first := "A"
	if value[0] == 'A' {
		first = "B"
	}
	tampered := first + value[1:]
	if _, err := sealer.Open(tampered, 4, time.Hour, time.Now()); err == nil {
		t.Fatal("expected tampered cookie to be rejected")
	}
}

func TestSealerReadsPreviousKeyDuringRotation(t *testing.T) {
	oldKey := []byte("01234567890123456789012345678901")
	newKey := []byte("abcdefghijklmnopqrstuvwxyz123456")
	oldSealer, err := NewSealer(oldKey)
	if err != nil {
		t.Fatalf("create old sealer: %v", err)
	}
	state := cookieTestState()
	if _, err := state.Add("old-session", 4); err != nil {
		t.Fatalf("add state: %v", err)
	}
	value, err := oldSealer.Seal(state, time.Now())
	if err != nil {
		t.Fatalf("seal old state: %v", err)
	}
	rotatedSealer, err := NewSealer(newKey, oldKey)
	if err != nil {
		t.Fatalf("create rotated sealer: %v", err)
	}
	opened, err := rotatedSealer.Open(value, 4, time.Hour, time.Now())
	if err != nil || opened.Sessions[0].IDPSessionID != "old-session" {
		t.Fatalf("previous key was not accepted: state=%+v err=%v", opened, err)
	}
	newValue, err := rotatedSealer.Seal(state, time.Now())
	if err != nil {
		t.Fatalf("seal with active key: %v", err)
	}
	if _, err := oldSealer.Open(newValue, 4, time.Hour, time.Now()); err == nil {
		t.Fatal("old key unexpectedly opened a cookie sealed with the new key")
	}
}

func FuzzSealerOpenDoesNotPanic(f *testing.F) {
	sealer, err := NewSealer([]byte("01234567890123456789012345678901"))
	if err != nil {
		f.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	state := NewState()
	if _, err := state.Add("fixture-session", 8); err != nil {
		f.Fatal(err)
	}
	state.IssuedAt = now.Unix()
	state.ExpiresAt = now.Add(time.Hour).Unix()
	sealed, err := sealer.Seal(state, now)
	if err != nil {
		f.Fatal(err)
	}
	f.Add("invalid")
	f.Add(sealed)
	f.Fuzz(func(t *testing.T, value string) {
		opened, err := sealer.Open(value, 8, time.Hour, now)
		if value == sealed && err != nil {
			t.Fatal("the valid seed did not open")
		}
		if err == nil && (opened.ActiveCount() != 1 || opened.ExpiresAt != state.ExpiresAt) {
			t.Fatal("decoded session does not match the fixture")
		}
	})
}

func cookieTestState() State {
	now := time.Now()
	state := NewState()
	state.IssuedAt = now.Unix()
	state.ExpiresAt = now.Add(time.Hour).Unix()
	return state
}

func TestCookieRequiresAnOrderedLifetime(t *testing.T) {
	sealer := newInvariantTestSealer(t)
	now := time.Now().Unix()
	for _, times := range [][2]int64{{0, 0}, {0, now + 60}, {now, 0}, {now + 60, now + 120}, {now, now}} {
		state := NewState()
		state.IssuedAt, state.ExpiresAt = times[0], times[1]
		if _, err := sealer.Seal(state, time.Now()); err == nil {
			t.Error("issued a cookie without a valid lifetime")
		}
		if _, err := sealer.Open(sealInvariantPayload(t, sealer, state), 4, time.Hour, time.Now()); err == nil {
			t.Error("accepted a cookie without a valid lifetime")
		}
	}
}
