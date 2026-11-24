package identity

import (
	"context"
	"os"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

func fixture(t *testing.T, tenant string) (Directory, context.Context, time.Time) {
	t.Helper()
	uri := os.Getenv("MONGO_TEST_URI")
	if uri == "" {
		t.Skip("MONGO_TEST_URI not set")
	}
	ctx := context.Background()
	mc, err := mongo.Connect(options.Client().ApplyURI(uri))
	if err != nil {
		t.Fatal(err)
	}
	db := mc.Database("fleetcore_identity_test")
	if err := db.Drop(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Drop(ctx); _ = mc.Disconnect(ctx) })
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	return Directory{DB: db, Tenant: tenant, Now: func() time.Time { return now }}, ctx, now
}

func (d Directory) putCert(t *testing.T, ctx context.Context, serial, hash string, notAfter time.Time, revoked bool) {
	t.Helper()
	doc := bson.D{{Key: "serial", Value: serial}, {Key: "cn", Value: "cn-" + serial}, {Key: "sha256", Value: hash}, {Key: "not_before", Value: notAfter.AddDate(-1, 0, 0)}, {Key: "not_after", Value: notAfter}, {Key: "revoked", Value: revoked}}
	if d.Tenant != "" {
		doc = append(doc, bson.E{Key: "t", Value: d.Tenant})
	}
	if _, err := d.DB.Collection(collCerts).InsertOne(ctx, doc); err != nil {
		t.Fatal(err)
	}
}

func (d Directory) assoc(t *testing.T, ctx context.Context, id, hash string) {
	t.Helper()
	doc := bson.D{{Key: "id", Value: id}, {Key: "sha256", Value: hash}}
	if d.Tenant != "" {
		doc = append(doc, bson.E{Key: "t", Value: d.Tenant})
	}
	if _, err := d.DB.Collection(collAssoc).InsertOne(ctx, doc); err != nil {
		t.Fatal(err)
	}
}

// Each device is reported by the certificate that expires last: a certificate a newer one replaced, one that was never used by a device, and one that was revoked do not count.
func TestExpiringReportsEachDevicesCurrentCertificate(t *testing.T) {
	for _, tenant := range []string{"", "acme"} {
		t.Run("tenant="+tenant, func(t *testing.T) {
			d, ctx, now := fixture(t, tenant)
			day := 24 * time.Hour
			// soon: one certificate, 10 days left
			d.putCert(t, ctx, "1", "h-soon", now.Add(10*day), false)
			d.assoc(t, ctx, "SOON", "h-soon")
			// renewed: the old one expires in 5 days, the new one in a year: not reported
			d.putCert(t, ctx, "2", "h-old", now.Add(5*day), false)
			d.putCert(t, ctx, "3", "h-new", now.Add(365*day), false)
			d.assoc(t, ctx, "RENEWED", "h-old")
			d.assoc(t, ctx, "RENEWED", "h-new")
			// lapsed: expired two days ago, nothing newer
			d.putCert(t, ctx, "4", "h-lapsed", now.Add(-2*day), false)
			d.assoc(t, ctx, "LAPSED", "h-lapsed")
			// abandoned: issued, never used by a device
			d.putCert(t, ctx, "5", "h-abandoned", now.Add(day), false)
			// revoked: its newer certificate was revoked, so the 20-day one is the current one
			d.putCert(t, ctx, "6", "h-r1", now.Add(20*day), false)
			d.putCert(t, ctx, "7", "h-r2", now.Add(300*day), true)
			d.assoc(t, ctx, "REVOKED", "h-r1")
			d.assoc(t, ctx, "REVOKED", "h-r2")
			// far: valid for years
			d.putCert(t, ctx, "8", "h-far", now.Add(1800*day), false)
			d.assoc(t, ctx, "FAR", "h-far")

			got, total, err := d.Expiring(ctx, 30*day, 0)
			if err != nil {
				t.Fatal(err)
			}
			var ids []string
			for _, c := range got {
				ids = append(ids, c.EnrollmentID)
			}
			want := []string{"LAPSED", "SOON", "REVOKED"}
			if total != 3 || len(ids) != 3 || ids[0] != want[0] || ids[1] != want[1] || ids[2] != want[2] {
				t.Fatalf("expiring: total %d, %v; want %v", total, ids, want)
			}
			if !got[0].Expired || got[0].ExpiresInSeconds != -2*86400 || got[1].Expired || got[1].ExpiresInSeconds != 10*86400 || got[1].Serial != "1" || got[1].CommonName != "cn-1" {
				t.Errorf("rows: %+v", got)
			}
			// a limit returns the soonest and still says how many there are
			got, total, _ = d.Expiring(ctx, 30*day, 2)
			if len(got) != 2 || total != 3 || got[0].EnrollmentID != "LAPSED" {
				t.Errorf("limit: %d rows of %d", len(got), total)
			}
			// a longer period reaches the renewed device's new certificate (a year), and the far device only past its date
			if _, total, _ := d.Expiring(ctx, 400*day, 0); total != 4 {
				t.Errorf("400 days: %d", total)
			}
			if _, total, _ := d.Expiring(ctx, 1700*day, 0); total != 4 {
				t.Errorf("1700 days: %d", total)
			}
			if _, total, _ := d.Expiring(ctx, 1900*day, 0); total != 5 {
				t.Errorf("1900 days: %d", total)
			}

			// the soonest valid certificate belongs to SOON (the lapsed one is expired, the old one was replaced, the abandoned one has no device)
			s, err := d.Soonest(ctx)
			if err != nil || s == nil || s.EnrollmentID != "SOON" || s.ExpiresInSeconds != 10*86400 {
				t.Errorf("soonest: %+v %v", s, err)
			}

			// per device
			m, err := d.ForEnrollments(ctx, []string{"RENEWED", "REVOKED", "NOBODY", "SOON"})
			if err != nil || len(m) != 3 || m["RENEWED"].Serial != "3" || m["REVOKED"].Serial != "6" || m["SOON"].Serial != "1" {
				t.Errorf("for enrollments: %+v %v", m, err)
			}
			if c, ok := m["NOBODY"]; ok {
				t.Errorf("a device with no certificate got %+v", c)
			}
		})
	}
}

// With no certificate that belongs to a device there is nothing soonest, and nothing expiring.
func TestSoonestWithNoDevices(t *testing.T) {
	d, ctx, now := fixture(t, "")
	d.putCert(t, ctx, "1", "h", now.Add(time.Hour), false) // never used
	if s, err := d.Soonest(ctx); err != nil || s != nil {
		t.Errorf("soonest: %+v %v", s, err)
	}
	if c, total, err := d.Expiring(ctx, 24*time.Hour, 0); err != nil || total != 0 || len(c) != 0 {
		t.Errorf("expiring: %v %d %v", c, total, err)
	}
}

// Another tenant's certificates and associations are not seen.
func TestTenantsAreSeparate(t *testing.T) {
	a, ctx, now := fixture(t, "acme")
	b := a
	b.Tenant = "globex"
	a.putCert(t, ctx, "1", "h-a", now.Add(time.Hour), false)
	a.assoc(t, ctx, "A-DEVICE", "h-a")
	if _, total, _ := b.Expiring(ctx, 24*time.Hour, 0); total != 0 {
		t.Errorf("globex sees %d of acme's certificates", total)
	}
	if s, _ := b.Soonest(ctx); s != nil {
		t.Errorf("globex sees acme's soonest: %+v", s)
	}
	if m, _ := b.ForEnrollments(ctx, []string{"A-DEVICE"}); len(m) != 0 {
		t.Errorf("globex sees acme's device: %+v", m)
	}
	if _, total, _ := a.Expiring(ctx, 24*time.Hour, 0); total != 1 {
		t.Errorf("acme sees %d", total)
	}
}
