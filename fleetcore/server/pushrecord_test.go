package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/micromdm/nanolib/log"
	"github.com/netquor/fleetcore/fleetcore/listing"
	"github.com/netquor/fleetcore/push"
	"github.com/netquor/fleetcore/push/apns"
)

type fakePusher map[string]*push.Response

func (f fakePusher) Push(context.Context, []string) (map[string]*push.Response, error) {
	return f, nil
}

type fakeRecorder struct {
	failed   map[string]listing.PushFailure
	accepted []string
}

func (f *fakeRecorder) RecordPushOutcomes(_ context.Context, failed map[string]listing.PushFailure, accepted []string) error {
	f.failed, f.accepted = failed, accepted
	return nil
}

// A refused token is recorded, an accepted push is noted so an earlier refusal is forgotten, and everything else (APNs busy, a transport error, a missing enrollment) is left alone. The
// answer of the push is passed on unchanged.
func TestRecordingPusherRecordsOnlyRefusedTokens(t *testing.T) {
	res := fakePusher{
		"ok":      {Id: "x"},
		"gone":    {Err: &apns.StatusError{Status: 410, Err: &apns.JSONPushError{Reason: "Unregistered"}}},
		"bad":     {Err: &apns.StatusError{Status: 400, Err: &apns.JSONPushError{Reason: "BadDeviceToken"}}},
		"busy":    {Err: &apns.StatusError{Status: 429, Err: &apns.JSONPushError{Reason: "TooManyRequests"}}},
		"offline": {Err: errors.New("dial tcp: no route")},
		"missing": {Err: errors.New("push data missing for id")},
		"nil":     nil,
	}
	rec := &fakeRecorder{}
	got, err := recordingPusher{Pusher: res, rec: rec, logger: log.NopLogger}.Push(context.Background(), []string{"ok", "gone", "bad", "busy", "offline", "missing", "nil"})
	if err != nil || len(got) != len(res) {
		t.Fatalf("the answer changed: %v %v", got, err)
	}
	if len(rec.failed) != 2 || rec.failed["gone"].Status != 410 || rec.failed["gone"].Reason != "Unregistered" || rec.failed["bad"].Reason != "BadDeviceToken" || rec.failed["gone"].At.IsZero() {
		t.Errorf("failed: %+v", rec.failed)
	}
	if len(rec.accepted) != 1 || rec.accepted[0] != "ok" {
		t.Errorf("accepted: %v", rec.accepted)
	}
}

type fakeTokens struct {
	mu      sync.Mutex
	cleared []string
	known   map[string]bool
}

func (f *fakeTokens) GetPushToken(_ context.Context, id string) (*listing.PushToken, error) {
	if !f.known[id] {
		return nil, nil
	}
	return &listing.PushToken{ID: id, Topic: "t", HasToken: true, Token: "0a0b0c", Stale: true, Failure: &listing.PushFailure{Status: 410, Reason: "Unregistered"}}, nil
}

func (f *fakeTokens) ClearPushToken(_ context.Context, id string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.known[id] {
		return false, nil
	}
	f.cleared = append(f.cleared, id)
	return true, nil
}

// The push-token routes read the state and clear the token; an unknown enrollment is a 404, and without a store the routes are not there.
func TestPushTokenRoutes(t *testing.T) {
	tok := &fakeTokens{known: map[string]bool{"DEV": true}}
	h := http.StripPrefix("/v1", listingHandler(nil, tok))
	do := func(method, path string) (int, string) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
		return rec.Code, rec.Body.String()
	}
	if code, b := do("GET", "/v1/enrollments/DEV/push-token"); code != 200 || !strings.Contains(b, `"stale":true`) || !strings.Contains(b, `"reason":"Unregistered"`) || !strings.Contains(b, `"token":"0a0b0c"`) {
		t.Errorf("GET: %d %s", code, b)
	}
	if code, _ := do("GET", "/v1/enrollments/NOPE/push-token"); code != 404 {
		t.Errorf("GET unknown: %d", code)
	}
	if code, _ := do("DELETE", "/v1/enrollments/NOPE/push-token"); code != 404 {
		t.Errorf("DELETE unknown: %d", code)
	}
	if code, b := do("DELETE", "/v1/enrollments/DEV/push-token"); code != 204 || b != "" || fmt.Sprint(tok.cleared) != "[DEV]" {
		t.Errorf("DELETE: %d %q %v", code, b, tok.cleared)
	}
	if code, _ := do("POST", "/v1/enrollments/DEV/push-token"); code != 405 {
		t.Errorf("POST: %d", code)
	}
	bare := http.StripPrefix("/v1", listingHandler(nil, nil))
	rec := httptest.NewRecorder()
	bare.ServeHTTP(rec, httptest.NewRequest("DELETE", "/v1/enrollments/DEV/push-token", nil))
	if rec.Code != 404 && rec.Code != 405 {
		t.Errorf("without a store: %d", rec.Code)
	}
}
