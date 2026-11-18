package docstorage_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	docmongo "github.com/netquor/fleetcore/docstore/mongo"
	"github.com/netquor/fleetcore/fleetcore/vault"
	"github.com/netquor/fleetcore/fleetcore/vault/docstorage"
)

// The vault of earlier versions (vault_secrets and vault_audit with the tenant in "t") is carried into the document store once.
func TestImportLegacyMongo(t *testing.T) {
	uri := os.Getenv(docmongo.TestURIEnv)
	if uri == "" {
		t.Skipf("%s not set", docmongo.TestURIEnv)
	}
	ctx := context.Background()
	mc, err := mongo.Connect(options.Client().ApplyURI(uri))
	if err != nil {
		t.Fatal(err)
	}
	var rnd [6]byte
	rand.Read(rnd[:])
	db := mc.Database("docstore_test_legacy_" + hex.EncodeToString(rnd[:]))
	t.Cleanup(func() { db.Drop(context.Background()); mc.Disconnect(context.Background()) })

	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	sec := db.Collection("vault_secrets")
	sec.InsertMany(ctx, []any{
		bson.D{{Key: "_id", Value: "acme\x1fm\x1fk\x1f1"}, {Key: "t", Value: "acme"}, {Key: "device", Value: "m"}, {Key: "kind", Value: "k"}, {Key: "version", Value: 1}, {Key: "current", Value: false}, {Key: "value", Value: "sealed-1"}, {Key: "created_at", Value: at}, {Key: "created_by", Value: "op"}},
		bson.D{{Key: "_id", Value: "acme\x1fm\x1fk\x1f2"}, {Key: "t", Value: "acme"}, {Key: "device", Value: "m"}, {Key: "kind", Value: "k"}, {Key: "version", Value: 2}, {Key: "current", Value: true}, {Key: "value", Value: "sealed-2"}, {Key: "created_at", Value: at.Add(time.Hour)}, {Key: "created_by", Value: "rot"}},
		bson.D{{Key: "_id", Value: "globex\x1fm\x1fk\x1f1"}, {Key: "t", Value: "globex"}, {Key: "device", Value: "m"}, {Key: "kind", Value: "k"}, {Key: "version", Value: 1}, {Key: "value", Value: "other"}, {Key: "created_at", Value: at}, {Key: "created_by", Value: "x"}},
	})
	db.Collection("vault_audit").InsertMany(ctx, []any{
		bson.D{{Key: "t", Value: "acme"}, {Key: "device", Value: "m"}, {Key: "kind", Value: "k"}, {Key: "action", Value: "stored"}, {Key: "who", Value: "op"}, {Key: "reason", Value: ""}, {Key: "at", Value: at}},
		bson.D{{Key: "t", Value: "acme"}, {Key: "device", Value: "m"}, {Key: "kind", Value: "k"}, {Key: "action", Value: "revealed"}, {Key: "who", Value: "alice"}, {Key: "reason", Value: "ticket"}, {Key: "at", Value: at.Add(2 * time.Hour)}},
		bson.D{{Key: "t", Value: "globex"}, {Key: "device", Value: "m"}, {Key: "kind", Value: "k"}, {Key: "action", Value: "stored"}, {Key: "who", Value: "z"}, {Key: "at", Value: at}},
	})

	be, err := docmongo.New(ctx, db, docstorage.Specs(), docmongo.WithPrefix("docs_"))
	if err != nil {
		t.Fatal(err)
	}
	repo, err := docstorage.New(be, "acme")
	if err != nil {
		t.Fatal(err)
	}
	s, a, err := repo.ImportLegacyMongo(ctx, db, "acme")
	if err != nil || s != 2 || a != 2 {
		t.Fatalf("import: %d %d %v", s, a, err)
	}
	rec, err := repo.LoadSecret(ctx, "m", "k", 0)
	if err != nil || rec.Version != 2 || rec.Sealed != "sealed-2" || rec.CreatedBy != "rot" || !rec.Current || !rec.CreatedAt.Equal(at.Add(time.Hour)) {
		t.Errorf("current: %+v %v", rec, err)
	}
	if rec, err := repo.LoadSecret(ctx, "m", "k", 1); err != nil || rec.Sealed != "sealed-1" || rec.Current {
		t.Errorf("v1: %+v %v", rec, err)
	}
	acc, _ := repo.ListAccess(ctx, "m", 10)
	if len(acc) != 2 || acc[0].Who != "alice" || acc[0].Reason != "ticket" || acc[1].Action != "stored" {
		t.Errorf("audit: %+v", acc)
	}
	// once: a second start copies nothing, and what was written since stays
	repo.SaveSecret(ctx, vault.SecretRecord{Device: "m", Kind: "k", Version: 3, Sealed: "sealed-3", CreatedAt: at})
	if s, a, err := repo.ImportLegacyMongo(ctx, db, "acme"); err != nil || s != 0 || a != 0 {
		t.Errorf("second import: %d %d %v", s, a, err)
	}
	if v, _ := repo.LatestVersion(ctx, "m", "k"); v != 3 {
		t.Errorf("latest %d", v)
	}
	// the other tenant brings its own, and sees nothing of acme's
	other, _ := docstorage.New(be, "globex")
	if s, a, err := other.ImportLegacyMongo(ctx, db, "globex"); err != nil || s != 1 || a != 1 {
		t.Errorf("globex import: %d %d %v", s, a, err)
	}
	if l, _ := other.ListSecrets(ctx, "m"); len(l) != 1 {
		t.Errorf("globex lists %+v", l)
	}
	// the old collections are left as they were
	if n, _ := sec.CountDocuments(ctx, bson.D{}); n != 3 {
		t.Errorf("legacy collection changed: %d", n)
	}
}
