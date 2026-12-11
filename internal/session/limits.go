package session

import (
	"errors"
	"time"
)

// ValidateLimits checks the bounds used by the cookie and its HTTP attributes.
func ValidateLimits(ttl time.Duration, slots int) error {
	if ttl < time.Second || ttl%time.Second != 0 {
		return errors.New("IDMUX_SESSION_TTL must be a positive whole number of seconds")
	}
	if slots < 1 || slots > 32 {
		return errors.New("IDMUX_MAX_SESSIONS must be between 1 and 32")
	}
	return nil
}
