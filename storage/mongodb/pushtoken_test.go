package mongodb

import (
	"testing"
	"time"

	"github.com/netquor/fleetcore/fleetcore/listing"
	"github.com/netquor/fleetcore/mdm"
)

// A token APNs refused is recorded, shows in the listing and the token state, is forgotten when a push is accepted again, and can be cleared: nothing is pushed for a cleared token until the
// device sends a new one, and that TokenUpdate also ends what was recorded.
func TestPushTokenState(t *testing.T) {
	s, ctx := adminFixture(t)
	enroll(t, ctx, s, "DEV-A", "")
	enroll(t, ctx, s, "DEV-B", "")

	tok, err := s.GetPushToken(ctx, "DEV-A")
	if err != nil || tok == nil || !tok.HasToken || tok.Stale || tok.Token != "0a0b0c" || tok.Topic != "com.apple.mgmt.External.x" {
		t.Fatalf("fresh token: %+v %v", tok, err)
	}
	if tok, err := s.GetPushToken(ctx, "NOPE"); err != nil || tok != nil {
		t.Errorf("unknown enrollment: %+v %v", tok, err)
	}

	at := time.Now().UTC().Truncate(time.Millisecond)
	if err := s.RecordPushOutcomes(ctx, map[string]listing.PushFailure{"DEV-A": {Status: 410, Reason: "Unregistered", At: at}}, []string{"DEV-B"}); err != nil {
		t.Fatal(err)
	}
	tok, _ = s.GetPushToken(ctx, "DEV-A")
	if !tok.Stale || tok.Failure == nil || tok.Failure.Status != 410 || tok.Failure.Reason != "Unregistered" || !tok.Failure.At.Equal(at) {
		t.Errorf("after a refusal: %+v", tok)
	}
	rows, _, _ := s.ListEnrollments(ctx, listing.EnrollmentFilter{}, listing.Page{})
	for _, r := range rows {
		if (r.ID == "DEV-A") != (r.PushFailure != nil) {
			t.Errorf("listing %s: push failure %+v", r.ID, r.PushFailure)
		}
	}
	// an accepted push to B changes nothing; one to A forgets the refusal
	if err := s.RecordPushOutcomes(ctx, nil, []string{"DEV-B", "DEV-A"}); err != nil {
		t.Fatal(err)
	}
	if tok, _ = s.GetPushToken(ctx, "DEV-A"); tok.Stale || tok.Failure != nil {
		t.Errorf("after an accepted push: %+v", tok)
	}

	// clearing: the token and push magic go, the enrollment stays, nothing is pushed to it, the other device is untouched
	_ = s.RecordPushOutcomes(ctx, map[string]listing.PushFailure{"DEV-A": {Status: 400, Reason: "BadDeviceToken", At: at}}, nil)
	if found, err := s.ClearPushToken(ctx, "DEV-A"); err != nil || !found {
		t.Fatalf("clear: %v %v", found, err)
	}
	if found, err := s.ClearPushToken(ctx, "NOPE"); err != nil || found {
		t.Errorf("clear unknown: %v %v", found, err)
	}
	tok, _ = s.GetPushToken(ctx, "DEV-A")
	if tok.HasToken || tok.Token != "" || tok.Stale || tok.Failure != nil || tok.ClearedAt.IsZero() {
		t.Errorf("after clearing: %+v", tok)
	}
	infos, err := s.RetrievePushInfo(ctx, []string{"DEV-A", "DEV-B"})
	if err != nil || len(infos) != 1 || infos["DEV-B"] == nil {
		t.Errorf("push info after clearing: %v %v", infos, err)
	}
	if enr, _ := s.GetEnrollment(ctx, "DEV-A"); enr == nil || !enr.Enabled {
		t.Errorf("the enrollment itself changed: %+v", enr)
	}

	// the device sends its token again
	tu := &mdm.TokenUpdate{Raw: []byte(`<?xml version="1.0"?><plist version="1.0"><dict><key>UDID</key><string>DEV-A</string></dict></plist>`)}
	tu.UDID, tu.MessageType.MessageType, tu.Topic, tu.PushMagic = "DEV-A", "TokenUpdate", "com.apple.mgmt.External.x", "magic2"
	if err := tu.SetTokenString("0d0e0f"); err != nil {
		t.Fatal(err)
	}
	r := mdm.NewRequestWithContext(ctx, nil)
	r.EnrollID = &mdm.EnrollID{Type: mdm.Device, ID: "DEV-A"}
	if err := s.StoreTokenUpdate(r, tu); err != nil {
		t.Fatal(err)
	}
	tok, _ = s.GetPushToken(ctx, "DEV-A")
	if !tok.HasToken || tok.Token != "0d0e0f" || !tok.ClearedAt.IsZero() {
		t.Errorf("after a new token: %+v", tok)
	}
	if infos, _ := s.RetrievePushInfo(ctx, []string{"DEV-A"}); infos["DEV-A"] == nil || infos["DEV-A"].PushMagic != "magic2" {
		t.Errorf("push info after a new token: %v", infos)
	}
	// a refusal recorded against an old token does not outlive a new one
	_ = s.RecordPushOutcomes(ctx, map[string]listing.PushFailure{"DEV-A": {Status: 410, Reason: "Unregistered", At: at}}, nil)
	if err := s.StoreTokenUpdate(r, tu); err != nil {
		t.Fatal(err)
	}
	if tok, _ = s.GetPushToken(ctx, "DEV-A"); tok.Stale || tok.Failure != nil {
		t.Errorf("a new token left the refusal: %+v", tok)
	}
}
