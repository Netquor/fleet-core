package server

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/micromdm/nanolib/log"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	docmongo "github.com/netquor/fleetcore/docstore/mongo"
	docpg "github.com/netquor/fleetcore/docstore/postgres"
	"github.com/netquor/fleetcore/fleetcore/vault"
	"github.com/netquor/fleetcore/fleetcore/vault/docstorage"
)

// The server takes the vault's backend from its configuration: the one it is given (Postgres), or MongoDB in PKIDB when none is, where it also brings the earlier vault along.
func TestVaultBackendChoice(t *testing.T) {
	ctx := context.Background()
	put := func(t *testing.T, repo vault.Repository) {
		t.Helper()
		if err := repo.SaveSecret(ctx, vault.SecretRecord{Device: "d", Kind: "k", Version: 1, Sealed: "s", CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
		if r, err := repo.LoadSecret(ctx, "d", "k", 0); err != nil || r.Sealed != "s" {
			t.Fatalf("%+v %v", r, err)
		}
	}
	t.Run("postgres", func(t *testing.T) {
		if os.Getenv(docpg.TestURLEnv) == "" {
			t.Skipf("%s not set", docpg.TestURLEnv)
		}
		be := docpg.Factory(t, docstorage.Specs()...)
		repo, err := openVaultRepo(ctx, Config{Docs: be, PKITenant: "acme"}, log.NopLogger)
		if err != nil {
			t.Fatal(err)
		}
		put(t, repo)
	})
	t.Run("mongo default", func(t *testing.T) {
		uri := os.Getenv(docmongo.TestURIEnv)
		if uri == "" {
			t.Skipf("%s not set", docmongo.TestURIEnv)
		}
		mc, err := mongo.Connect(options.Client().ApplyURI(uri))
		if err != nil {
			t.Fatal(err)
		}
		db := mc.Database("docstore_test_server_vault")
		db.Drop(ctx)
		t.Cleanup(func() { db.Drop(ctx); mc.Disconnect(ctx) })
		db.Collection("vault_secrets").InsertOne(ctx, bson.D{{Key: "t", Value: "acme"}, {Key: "device", Value: "old"}, {Key: "kind", Value: "k"}, {Key: "version", Value: 1}, {Key: "value", Value: "sealed"}, {Key: "created_at", Value: time.Now()}, {Key: "created_by", Value: "x"}})
		repo, err := openVaultRepo(ctx, Config{PKIDB: db, PKITenant: "acme"}, log.NopLogger)
		if err != nil {
			t.Fatal(err)
		}
		if r, err := repo.LoadSecret(ctx, "old", "k", 0); err != nil || r.Sealed != "sealed" {
			t.Errorf("the earlier vault did not come along: %+v %v", r, err)
		}
		put(t, repo)
		if n, _ := db.Collection("docs_vault_secrets").CountDocuments(ctx, bson.D{}); n != 2 {
			t.Errorf("docs_vault_secrets holds %d", n)
		}
	})
}
