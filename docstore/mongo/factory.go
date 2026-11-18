package mongo

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"strings"
	"time"

	mgo "go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/netquor/fleetcore/docstore"
)

// TestURIEnv names the environment variable holding the MongoDB test server,
// for example mongodb://127.0.0.1:27018/?replicaSet=rs0&directConnection=true.
const TestURIEnv = "MONGO_TEST_URI"

// Factory is the docstore.Factory for this adapter. It connects to
// $MONGO_TEST_URI, makes a scratch database named docstore_test_<random>
// that holds only the given collections, and drops it (and disconnects) in
// t.Cleanup. It never touches another database.
func Factory(t docstore.TB, specs ...docstore.CollectionSpec) docstore.Backend {
	t.Helper()
	uri := os.Getenv(TestURIEnv)
	if uri == "" {
		t.Fatalf("%s is not set", TestURIEnv)
		return nil
	}
	client, err := mgo.Connect(options.Client().ApplyURI(uri))
	if err != nil {
		t.Fatalf("mongo connect: %v", err)
		return nil
	}
	var rnd [6]byte
	_, _ = rand.Read(rnd[:])
	name := "docstore_test_" + hex.EncodeToString(rnd[:])
	if strings.Contains(name, "fleetcore_local") {
		t.Fatalf("refusing to use database %s", name)
	}
	db := client.Database(name)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := db.Drop(ctx); err != nil {
			t.Logf("drop %s: %v", name, err)
		}
		_ = client.Disconnect(ctx)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := client.Ping(ctx, nil); err != nil {
		t.Fatalf("mongo ping: %v", err)
		return nil
	}
	b, err := New(ctx, db, specs)
	if err != nil {
		t.Fatalf("mongo.New: %v", err)
		return nil
	}
	return b
}
