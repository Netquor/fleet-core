package mongodb

import (
	"context"
	"github.com/netquor/fleetcore/fleetcore/listing"
	"os"
	"testing"
	"time"

	"github.com/netquor/fleetcore/mdm"
	"go.mongodb.org/mongo-driver/v2/bson"
)

func adminFixture(t *testing.T) (*MongoDBStorage, context.Context) {
	uri := os.Getenv("MONGO_TEST_URI")
	if uri == "" {
		t.Skip("MONGO_TEST_URI not set")
	}
	ctx := context.Background()
	s, err := New(ctx, WithURI(uri), WithoutIndexes(), WithDatabase("fleetcore_admin_storage_test"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.db.Drop(ctx); _ = s.Close(ctx) })
	if err := s.db.Drop(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.EnsureIndexes(ctx); err != nil {
		t.Fatal(err)
	}
	return s, ctx
}

func enroll(t *testing.T, ctx context.Context, s *MongoDBStorage, dev, user string) {
	t.Helper()
	plist := func(extra string) []byte {
		return []byte(`<?xml version="1.0"?><plist version="1.0"><dict><key>UDID</key><string>` + dev + `</string>` + extra + `</dict></plist>`)
	}
	rq := func(id, parent string, typ mdm.EnrollType) *mdm.Request {
		r := mdm.NewRequestWithContext(ctx, nil)
		r.EnrollID = &mdm.EnrollID{Type: typ, ID: id, ParentID: parent}
		return r
	}
	au := &mdm.Authenticate{Topic: "com.apple.mgmt.External.x", SerialNumber: "SN-" + dev, Raw: plist("")}
	au.UDID, au.MessageType.MessageType = dev, "Authenticate"
	if err := s.StoreAuthenticate(rq(dev, "", mdm.Device), au); err != nil {
		t.Fatal(err)
	}
	tu := &mdm.TokenUpdate{Raw: plist("")}
	tu.UDID, tu.MessageType.MessageType, tu.Topic, tu.PushMagic = dev, "TokenUpdate", "com.apple.mgmt.External.x", "magic"
	if err := tu.SetTokenString("0a0b0c"); err != nil {
		t.Fatal(err)
	}
	if err := s.StoreTokenUpdate(rq(dev, "", mdm.Device), tu); err != nil {
		t.Fatal(err)
	}
	if err := s.AssociateCertHash(rq(dev, "", mdm.Device), "HASH-"+dev); err != nil {
		t.Fatal(err)
	}
	if user != "" {
		uid := dev + ":" + user
		ut := &mdm.TokenUpdate{Raw: plist("")}
		ut.UDID, ut.MessageType.MessageType, ut.Topic, ut.PushMagic, ut.UserID = dev, "TokenUpdate", "com.apple.mgmt.External.x", "magic", user
		if err := ut.SetTokenString("0d0e0f"); err != nil {
			t.Fatal(err)
		}
		if err := s.StoreTokenUpdate(rq(uid, dev, mdm.User), ut); err != nil {
			t.Fatal(err)
		}
	}
}

func command(uuid string) *mdm.Command {
	c := &mdm.Command{CommandUUID: uuid, Raw: []byte(`<?xml version="1.0"?><plist version="1.0"><dict><key>CommandUUID</key><string>` + uuid + `</string><key>Command</key><dict><key>RequestType</key><string>DeviceInformation</string></dict></dict></plist>`)}
	c.Command.RequestType = "DeviceInformation"
	return c
}

// Deleting a device takes its enrollments (the user channels too), queue, results and certificate associations, and keeps what another device still has queued; doing it twice is harmless.
func TestDeleteDevice(t *testing.T) {
	s, ctx := adminFixture(t)
	enroll(t, ctx, s, "DEV-A", "USER-1")
	enroll(t, ctx, s, "DEV-B", "")
	if _, err := s.EnqueueCommand(ctx, []string{"DEV-A", "DEV-A:USER-1", "DEV-B"}, command("SHARED")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.EnqueueCommand(ctx, []string{"DEV-A"}, command("ONLY-A")); err != nil {
		t.Fatal(err)
	}
	removed, err := s.DeleteDevice(ctx, "DEV-A")
	if err != nil {
		t.Fatal(err)
	}
	if len(removed) != 2 {
		t.Errorf("removed %v, want the device and its user channel", removed)
	}
	if rows, _, _ := s.ListEnrollments(ctx, listing.EnrollmentFilter{}, listing.Page{}); len(rows) != 1 || rows[0].ID != "DEV-B" {
		t.Errorf("enrollments left: %+v", rows)
	}
	if rows, _, _ := s.ListQueue(ctx, listing.QueueFilter{}, listing.Page{}); len(rows) != 1 || rows[0].ID != "DEV-B" || rows[0].CommandUUID != "SHARED" {
		t.Errorf("queue left: %+v", rows)
	}
	for _, c := range []struct {
		coll string
		want int64
	}{{cCommands, 1}, {cDevices, 1}, {cUsers, 0}, {cCertAuth, 1}, {cEnrollments, 1}} {
		if n, _ := s.db.Collection(c.coll).CountDocuments(ctx, bson.D{}); n != c.want {
			t.Errorf("%s holds %d documents, want %d", c.coll, n, c.want)
		}
	}
	if has, _ := s.HasCertHash(func() *mdm.Request {
		r := mdm.NewRequestWithContext(ctx, nil)
		r.EnrollID = &mdm.EnrollID{Type: mdm.Device, ID: "DEV-A"}
		return r
	}(), "HASH-DEV-A"); has {
		t.Error("the certificate association survived")
	}
	// the same again, and a device that never existed
	for _, id := range []string{"DEV-A", "NEVER"} {
		if removed, err := s.DeleteDevice(ctx, id); err != nil || len(removed) != 0 {
			t.Errorf("deleting %s again: %v %v", id, removed, err)
		}
	}
}

func TestSummarizeQueue(t *testing.T) {
	s, ctx := adminFixture(t)
	enroll(t, ctx, s, "DEV-A", "")
	enroll(t, ctx, s, "DEV-B", "")
	if _, err := s.EnqueueCommand(ctx, []string{"DEV-A", "DEV-B"}, command("C1")); err != nil {
		t.Fatal(err)
	}
	sum, err := s.SummarizeQueue(ctx, "", time.Hour, 0)
	if err != nil || sum.Pending != 2 || sum.StalePending != 0 || len(sum.StaleIDs) != 0 {
		t.Errorf("fresh: %+v %v", sum, err)
	}
	time.Sleep(20 * time.Millisecond)
	sum, _ = s.SummarizeQueue(ctx, "", 0, 0)
	if sum.StalePending != 2 || len(sum.StaleIDs) != 2 || sum.StaleIDs[0] != "DEV-A" {
		t.Errorf("stale: %+v", sum)
	}
	if sum, _ = s.SummarizeQueue(ctx, "DEV-B", 0, 1); sum.Pending != 1 || len(sum.StaleIDs) != 1 || sum.StaleIDs[0] != "DEV-B" {
		t.Errorf("one device: %+v", sum)
	}
}

func TestPushCertManager(t *testing.T) {
	s, ctx := adminFixture(t)
	if info, err := s.ActivePushCert(ctx); err != nil || info != nil {
		t.Fatalf("empty: %v %v", info, err)
	}
	if ok, err := s.DeletePushCert(ctx, "none"); err != nil || ok {
		t.Errorf("deleting what is not there: %v %v", ok, err)
	}
}
