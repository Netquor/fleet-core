// Package listing is the read side of the management API for enrollments, the command queue and the command history: the types a listing returns, the filters
// it takes, and the Lister port a storage implements. The HTTP handlers (fleetcore/server) depend on this package and not on a storage; storage/mongodb is
// one adapter of it. A listing is in pages: a page ends with an opaque cursor that gives the next page, stays valid while data is added, and never skips or
// repeats a row.
package listing

import (
	"context"
	"time"
)

// Page is how much to return and where to continue.
type Page struct {
	// After is the cursor of the previous page; empty for the first.
	After string
	// Limit is the page size (default 100, at most 1000).
	Limit int
}

// Size is the page size with the default and the maximum applied.
func (p Page) Size() int64 {
	switch {
	case p.Limit <= 0:
		return 100
	case p.Limit > 1000:
		return 1000
	}
	return int64(p.Limit)
}

// EnrollmentFilter selects enrollments. Zero values select everything.
type EnrollmentFilter struct {
	DeviceID string
	// Type is the enrollment type: Device, User, User Enrollment (Device), User Enrollment, Shared iPad.
	Type    string
	Enabled *bool
}

// Enrollment is one enrolled channel (a device, a user channel of a device, or a User Enrollment).
type Enrollment struct {
	ID         string    `json:"id"`
	DeviceID   string    `json:"device_id"`
	UserID     string    `json:"user_id,omitempty"`
	Type       string    `json:"type"`
	Topic      string    `json:"topic"`
	Enabled    bool      `json:"enabled"`
	LastSeenAt time.Time `json:"last_seen_at"`
	EnrolledAt time.Time `json:"enrolled_at"`
	// PushFailure is set while the last push APNs refused for this enrollment was a refusal of its token (see PushToken); a TokenUpdate, an accepted push or a clearing of the token ends it.
	PushFailure *PushFailure `json:"push_failure,omitempty"`
}

// QueueFilter selects queue entries (a command for an enrollment).
type QueueFilter struct {
	// ID is the enrollment; empty for all.
	ID          string
	CommandUUID string
	// Status: pending (no answer yet), acknowledged, error, notnow, or empty for every status.
	Status      string
	RequestType string
	// IncludeResult adds the device's answer, as the raw plist text, to the entries that have one.
	IncludeResult bool
}

// QueueEntry is one command queued for one enrollment, with how it went.
type QueueEntry struct {
	ID          string     `json:"id"`
	CommandUUID string     `json:"command_uuid"`
	RequestType string     `json:"request_type,omitempty"`
	Status      string     `json:"status"`
	Active      bool       `json:"active"`
	Priority    int        `json:"priority"`
	QueuedAt    time.Time  `json:"queued_at"`
	ResultAt    *time.Time `json:"result_at,omitempty"`
	NotNowTally int        `json:"not_now_tally,omitempty"`
	// ResultPlist is the device's answer as the XML plist it sent (only with QueueFilter.IncludeResult, and only once it answered).
	ResultPlist string `json:"result_plist,omitempty"`
}

// CommandInfo is a command in the history.
type CommandInfo struct {
	CommandUUID string    `json:"command_uuid"`
	RequestType string    `json:"request_type"`
	CreatedAt   time.Time `json:"created_at"`
	// Command is the command as JSON, when asked for.
	Command map[string]any `json:"command,omitempty"`
}

// QueueSummary counts commands nobody has answered yet.
type QueueSummary struct {
	// Pending is how many queue entries have no answer yet (a NotNow answer is not pending).
	Pending int64 `json:"pending"`
	// StalePending is how many of them were queued longer ago than the cutoff.
	StalePending int64 `json:"stale_pending"`
	// StaleIDs are the enrollments that have a stale pending command (at most the limit asked for).
	StaleIDs []string `json:"stale_ids"`
}

// Lister is what the listing API needs from a storage.
type Lister interface {
	ListEnrollments(ctx context.Context, f EnrollmentFilter, p Page) ([]Enrollment, string, error)
	GetEnrollment(ctx context.Context, id string) (*Enrollment, error)
	ListQueue(ctx context.Context, f QueueFilter, p Page) ([]QueueEntry, string, error)
	ListCommands(ctx context.Context, requestType string, contents bool, p Page) ([]CommandInfo, string, error)
	// SummarizeQueue counts pending commands across all enrollments, or one enrollment's when id is given. A command is stale when it was queued more than olderThan ago.
	SummarizeQueue(ctx context.Context, id string, olderThan time.Duration, idLimit int) (*QueueSummary, error)
}

// PushFailure is the last time APNs refused a push to an enrollment because its device token is not usable.
type PushFailure struct {
	// Status is the HTTP status APNs answered with (410 when the token is no longer registered).
	Status int `json:"status"`
	// Reason is what APNs said: Unregistered, BadDeviceToken.
	Reason string    `json:"reason,omitempty"`
	At     time.Time `json:"at"`
}

// PushToken is what is known about the APNs token of an enrollment. The token itself is not returned in full: it is enough to tell one from another.
type PushToken struct {
	ID    string `json:"id"`
	Topic string `json:"topic"`
	// HasToken is false after the token was cleared, until the device sends a new one (a TokenUpdate).
	HasToken bool `json:"has_token"`
	// Token is the start of the token, in hex.
	Token string `json:"token,omitempty"`
	// Stale is true when APNs refused the last push as 410 Unregistered or BadDeviceToken; Failure says when and why.
	Stale   bool         `json:"stale"`
	Failure *PushFailure `json:"failure,omitempty"`
	// ClearedAt is when an administrator cleared the token.
	ClearedAt time.Time `json:"cleared_at,omitempty"`
}

// PushTokens is what the push-token API needs from a storage.
type PushTokens interface {
	// GetPushToken returns the token state of an enrollment; nil when there is no such enrollment.
	GetPushToken(ctx context.Context, id string) (*PushToken, error)
	// ClearPushToken forgets the enrollment's push token and push magic, so nothing is sent to APNs for it until the device sends a TokenUpdate. It reports whether the enrollment exists.
	ClearPushToken(ctx context.Context, id string) (bool, error)
}

// PushRecorder keeps the outcome of pushes, so a token APNs refuses can be found and cleared.
type PushRecorder interface {
	// RecordPushOutcomes stores the refusals (by enrollment ID) and clears the earlier refusal of the enrollments whose push was accepted.
	RecordPushOutcomes(ctx context.Context, failed map[string]PushFailure, accepted []string) error
}
