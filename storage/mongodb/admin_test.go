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
	// the deleted device's certificate is revoked; the other device's is not
	for hash, want := range map[string]bool{"HASH-DEV-A": true, "HASH-DEV-B": false} {
		if got, err := s.IsCertHashRevoked(ctx, hash); err != nil || got != want {
			t.Errorf("IsCertHashRevoked(%s) = %v, %v; want %v", hash, got, err, want)
		}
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

// Pruning removes answered commands older than the cutoff (and the commands nothing queues any more), and nothing else: not what waits, not a NotNow, not a newer answer, and not a command
// another device has not answered yet.
func TestPruneCommands(t *testing.T) {
	s, ctx := adminFixture(t)
	enroll(t, ctx, s, "DEV-A", "")
	enroll(t, ctx, s, "DEV-B", "")
	for _, u := range []string{"OLD-OK", "SHARED", "WAITING", "NOTNOW", "NEW-OK"} {
		ids := []string{"DEV-A"}
		if u == "SHARED" {
			ids = []string{"DEV-A", "DEV-B"}
		}
		if _, err := s.EnqueueCommand(ctx, ids, command(u)); err != nil {
			t.Fatal(err)
		}
	}
	report := func(dev, uuid, status string) {
		t.Helper()
		r := mdm.NewRequestWithContext(ctx, nil)
		r.EnrollID = &mdm.EnrollID{Type: mdm.Device, ID: dev}
		res := &mdm.CommandResults{Raw: []byte("<plist/>")}
		res.CommandUUID, res.Status = uuid, status
		if err := s.StoreCommandReport(r, res); err != nil {
			t.Fatal(err)
		}
	}
	report("DEV-A", "OLD-OK", "Acknowledged")
	report("DEV-A", "SHARED", "Error")
	report("DEV-A", "NOTNOW", "NotNow")
	report("DEV-A", "NEW-OK", "Acknowledged")
	// age the first two answers and the NotNow one by a month
	old := time.Now().Add(-30 * 24 * time.Hour)
	if _, err := s.db.Collection(cQueue).UpdateMany(ctx, bson.D{{Key: "command_uuid", Value: bson.D{{Key: "$in", Value: bson.A{"OLD-OK", "SHARED", "NOTNOW"}}}}, {Key: "id", Value: "DEV-A"}}, bson.D{{Key: "$set", Value: bson.D{{Key: "result_at", Value: old}}}}); err != nil {
		t.Fatal(err)
	}
	q, c, err := s.PruneCommands(ctx, time.Now().Add(-7*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if q != 2 || c != 1 {
		t.Errorf("pruned %d queue entries and %d commands, want 2 and 1 (OLD-OK goes with its command; SHARED's entry goes but DEV-B still has the command)", q, c)
	}
	left := map[string]bool{}
	cur, _ := s.db.Collection(cQueue).Find(ctx, bson.D{})
	var rows []struct {
		ID   string `bson:"id"`
		UUID string `bson:"command_uuid"`
	}
	_ = cur.All(ctx, &rows)
	for _, r := range rows {
		left[r.ID+"/"+r.UUID] = true
	}
	for _, want := range []string{"DEV-A/WAITING", "DEV-A/NOTNOW", "DEV-A/NEW-OK", "DEV-B/SHARED"} {
		if !left[want] {
			t.Errorf("%s was pruned", want)
		}
	}
	if len(left) != 4 {
		t.Errorf("queue left: %v", left)
	}
	if n, _ := s.db.Collection(cCommands).CountDocuments(ctx, bson.D{{Key: "command_uuid", Value: "SHARED"}}); n != 1 {
		t.Errorf("the shared command was deleted while DEV-B still queues it")
	}
	if q, c, err := s.PruneCommands(ctx, time.Now().Add(-7*24*time.Hour)); err != nil || q != 0 || c != 0 {
		t.Errorf("a second prune: %d %d %v", q, c, err)
	}
}
