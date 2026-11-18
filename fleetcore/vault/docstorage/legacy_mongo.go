package docstorage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"

	"github.com/netquor/fleetcore/docstore"
	"github.com/netquor/fleetcore/fleetcore/vault"
)

// legacyMarker is the id of the state document that says the import ran.
const legacyMarker = "legacy_mongo_import"

// ImportLegacyMongo copies the vault of earlier versions (the MongoDB collections vault_secrets and vault_audit, one document per version or entry, with the tenant in "t") into the repository, once. Values are copied as they are (still sealed). The old collections are left untouched, so an older binary keeps working against them.
// It is meant for the Mongo backend only: a deployment that starts on Postgres has no legacy data. Running it again after it finished does nothing; running it again after it failed half way is safe (versions already copied are skipped, audit entries keep their old ids).
func (r *Repo) ImportLegacyMongo(ctx context.Context, db *mongo.Database, tenant string) (secrets, audits int, err error) {
	if _, err := r.state.Get(ctx, legacyMarker); err == nil {
		return 0, 0, nil
	} else if !errors.Is(err, docstore.ErrNotFound) {
		return 0, 0, err
	}
	cur, err := db.Collection("vault_secrets").Find(ctx, scope(tenant))
	if err != nil {
		return 0, 0, err
	}
	defer cur.Close(ctx)
	for cur.Next(ctx) {
		var d struct {
			Device    string    `bson:"device"`
			Kind      string    `bson:"kind"`
			Version   int       `bson:"version"`
			Value     string    `bson:"value"`
			CreatedAt time.Time `bson:"created_at"`
			CreatedBy string    `bson:"created_by"`
		}
		if err := cur.Decode(&d); err != nil {
			return secrets, audits, fmt.Errorf("legacy vault_secrets: %w", err)
		}
		if d.Version < 1 {
			r.skipped++ // a row without a usable version cannot be stored; skip it instead of refusing to start
			continue
		}
		switch err := r.SaveSecret(ctx, vault.SecretRecord{Device: d.Device, Kind: d.Kind, Version: d.Version, Sealed: d.Value, CreatedAt: d.CreatedAt, CreatedBy: d.CreatedBy}); {
		case err == nil:
			secrets++
		case errors.Is(err, vault.ErrVersionTaken):
		default:
			return secrets, audits, err
		}
	}
	if err := cur.Err(); err != nil {
		return secrets, audits, err
	}

	acur, err := db.Collection("vault_audit").Find(ctx, scope(tenant))
	if err != nil {
		return secrets, audits, err
	}
	defer acur.Close(ctx)
	for acur.Next(ctx) {
		var d struct {
			ID     bson.RawValue `bson:"_id"`
			Device string        `bson:"device"`
			Kind   string        `bson:"kind"`
			Action string        `bson:"action"`
			Who    string        `bson:"who"`
			Reason string        `bson:"reason"`
			At     time.Time     `bson:"at"`
		}
		if err := acur.Decode(&d); err != nil {
			return secrets, audits, fmt.Errorf("legacy vault_audit: %w", err)
		}
		id := "legacy-" + d.ID.String()
		if oid, ok := d.ID.ObjectIDOK(); ok {
			id = "legacy-" + oid.Hex()
		}
		err := r.putAccess(ctx, id, vault.Access{Device: d.Device, Kind: d.Kind, Action: d.Action, Who: d.Who, Reason: d.Reason, At: d.At})
		switch {
		case err == nil:
			audits++
		case errors.Is(err, docstore.ErrConflict):
		default:
			return secrets, audits, err
		}
	}
	if err := acur.Err(); err != nil {
		return secrets, audits, err
	}

	marker, _ := json.Marshal(map[string]any{"at": time.Now().UTC().Format(time.RFC3339), "secrets": secrets, "audits": audits})
	if _, err := r.state.Put(ctx, legacyMarker, marker, nil); err != nil {
		return secrets, audits, err
	}
	return secrets, audits, nil
}

// scope selects one tenant's legacy documents: the tenant is in "t", and a deployment without a tenant id has no "t" at all.
func scope(tenant string) bson.D {
	if tenant == "" {
		return bson.D{{Key: "t", Value: bson.D{{Key: "$exists", Value: false}}}}
	}
	return bson.D{{Key: "t", Value: tenant}}
}
