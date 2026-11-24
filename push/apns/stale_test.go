package apns

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// Only a token APNs refuses as gone or invalid is stale; a busy or failing APNs, a refused certificate and a transport error are not.
func TestStaleToken(t *testing.T) {
	for _, c := range []struct {
		name   string
		err    error
		status int
		reason string
		stale  bool
	}{
		{"unregistered", newError(strings.NewReader(`{"reason":"Unregistered","timestamp":1700000000}`), 410), 410, "Unregistered", true},
		{"gone with no body", newError(strings.NewReader(``), 410), 410, "", true},
		{"bad device token", newError(strings.NewReader(`{"reason":"BadDeviceToken"}`), 400), 400, "BadDeviceToken", true},
		{"wrapped", fmt.Errorf("topic x: %w", newError(strings.NewReader(`{"reason":"BadDeviceToken"}`), 400)), 400, "BadDeviceToken", true},
		{"bad certificate", newError(strings.NewReader(`{"reason":"BadCertificate"}`), 403), 403, "BadCertificate", false},
		{"too many requests", newError(strings.NewReader(`{"reason":"TooManyRequests"}`), 429), 429, "TooManyRequests", false},
		{"server error", newError(strings.NewReader(`{"reason":"InternalServerError"}`), 500), 500, "InternalServerError", false},
		{"topic mismatch", newError(strings.NewReader(`{"reason":"DeviceTokenNotForTopic"}`), 400), 400, "DeviceTokenNotForTopic", false},
		{"transport", errors.New("connection refused"), 0, "", false},
		{"nil", nil, 0, "", false},
	} {
		status, reason, stale := StaleToken(c.err)
		if status != c.status || reason != c.reason || stale != c.stale {
			t.Errorf("%s: StaleToken = %d %q %v; want %d %q %v", c.name, status, reason, stale, c.status, c.reason, c.stale)
		}
	}
	// the message is what it always was
	if got := newError(strings.NewReader(`{"reason":"Unregistered"}`), 410).Error(); got != "push HTTP status: 410: APNs push error: Unregistered" {
		t.Errorf("message %q", got)
	}
}
