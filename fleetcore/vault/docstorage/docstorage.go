// Package docstorage implements vault.Repository over the generic document port (docstore.Collection), so the vault runs unchanged on MongoDB or Postgres.
// Values arrive here already sealed; this package stores and finds them and knows nothing about keys. Tenant isolation is the docstore adapter's: the repository is made from a Store that is bound to one tenant.
package docstorage

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/netquor/fleetcore/docstore"
	"github.com/netquor/fleetcore/fleetcore/vault"
)

// Collection names. Backends hold them under their own naming (a prefix on MongoDB, a table name on Postgres).
const (
	SecretsCollection = "vault_secrets"
	AuditCollection   = "vault_audit"
	// StateCollection holds one-off markers (see ImportLegacyMongo).
	StateCollection = "vault_state"
)

// SoleTenant is the tenant a deployment without a tenant id (the database belongs to one tenant) is stored under.
const SoleTenant = "_"

// Specs declares the vault's collections and every path it queries, for the backend's index registry. Hand them to the backend when it is made.
func Specs() []docstore.CollectionSpec {
	return []docstore.CollectionSpec{
		{Name: SecretsCollection, Indexes: []docstore.Index{{
			Name: "device_kind_version", Unique: true,
			Paths: []docstore.IndexPath{
				{Path: "device", Type: docstore.TypeString},
				{Path: "kind", Type: docstore.TypeString},
				{Path: "version", Type: docstore.TypeNumber, Desc: true},
			},
		}}},
		{Name: AuditCollection, Indexes: []docstore.Index{{
			Name: "device_at",
			Paths: []docstore.IndexPath{
				{Path: "device", Type: docstore.TypeString},
				{Path: "at", Type: docstore.TypeTime, Desc: true},
			},
		}}},
		{Name: StateCollection},
	}
}

// Repo is the vault.Repository over docstore collections.
type Repo struct {
	secrets, audit, state docstore.Collection
	// skipped counts legacy secret rows the last import left out (version below 1).
	skipped int
}

// LegacySkipped is the number of legacy vault_secrets rows the import skipped because they carried no usable version.
func (r *Repo) LegacySkipped() int { return r.skipped }

var _ vault.Repository = (*Repo)(nil)

// New binds the repository to a tenant of the backend. An empty tenant (a deployment whose database belongs to one tenant) is stored under SoleTenant. The backend must have been made with Specs().
func New(be docstore.Backend, tenant string) (*Repo, error) {
	if tenant == "" {
		tenant = SoleTenant
	}
	st, err := be.Store(tenant)
	if err != nil {
		return nil, err
	}
	r := &Repo{}
	for name, dst := range map[string]*docstore.Collection{SecretsCollection: &r.secrets, AuditCollection: &r.audit, StateCollection: &r.state} {
		if *dst, err = st.Collection(name); err != nil {
			return nil, fmt.Errorf("vault docstorage: %w", err)
		}
	}
	return r, nil
}

// secretBody and accessBody are the stored shapes. Times are RFC 3339 strings at declared time paths.
type secretBody struct {
	Device    string `json:"device"`
	Kind      string `json:"kind"`
	Version   int    `json:"version"`
	Value     string `json:"value"`
	CreatedAt string `json:"created_at"`
	CreatedBy string `json:"created_by"`
}

type accessBody struct {
	Device string `json:"device"`
	Kind   string `json:"kind"`
	Action string `json:"action"`
	Who    string `json:"who"`
	Reason string `json:"reason,omitempty"`
	At     string `json:"at"`
}

const timeLayout = "2006-01-02T15:04:05.000Z07:00"

func fmtTime(t time.Time) string { return t.UTC().Format(timeLayout) }

// secretID is the document id of one version: a digest, so no device or kind name can collide with another or break an id rule.
func secretID(device, kind string, version int) string {
	h := sha256.New()
	for _, p := range []string{device, kind, strconv.Itoa(version)} {
		h.Write([]byte(strconv.Itoa(len(p))))
		h.Write([]byte{':'})
		h.Write([]byte(p))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (r *Repo) SaveSecret(ctx context.Context, rec vault.SecretRecord) error {
	if rec.Version < 1 {
		return fmt.Errorf("vault: version %d: versions start at 1", rec.Version)
	}
	body, err := json.Marshal(secretBody{Device: rec.Device, Kind: rec.Kind, Version: rec.Version, Value: rec.Sealed, CreatedAt: fmtTime(rec.CreatedAt), CreatedBy: rec.CreatedBy})
	if err != nil {
		return err
	}
	_, err = r.secrets.Put(ctx, secretID(rec.Device, rec.Kind, rec.Version), body, docstore.PtrRev(0))
	if errors.Is(err, docstore.ErrConflict) || errors.Is(err, docstore.ErrDuplicate) {
		return vault.ErrVersionTaken
	}
	return err
}

func (r *Repo) LatestVersion(ctx context.Context, device, kind string) (int, error) {
	page, err := r.secrets.Find(ctx, docstore.Query{
		Filter: docstore.And(docstore.Eq("device", device), docstore.Eq("kind", kind)),
		Sort:   docstore.Sort{Path: "version", Desc: true},
		Limit:  1,
	})
	if err != nil || len(page.Docs) == 0 {
		return 0, err
	}
	b, err := decodeSecret(page.Docs[0])
	return b.Version, err
}

func (r *Repo) LoadSecret(ctx context.Context, device, kind string, version int) (vault.SecretRecord, error) {
	var doc docstore.Document
	if version <= 0 {
		page, err := r.secrets.Find(ctx, docstore.Query{
			Filter: docstore.And(docstore.Eq("device", device), docstore.Eq("kind", kind)),
			Sort:   docstore.Sort{Path: "version", Desc: true},
			Limit:  1,
		})
		if err != nil {
			return vault.SecretRecord{}, err
		}
		if len(page.Docs) == 0 {
			return vault.SecretRecord{}, vault.ErrNotFound
		}
		doc = page.Docs[0]
	} else {
		var err error
		if doc, err = r.secrets.Get(ctx, secretID(device, kind, version)); errors.Is(err, docstore.ErrNotFound) {
			return vault.SecretRecord{}, vault.ErrNotFound
		} else if err != nil {
			return vault.SecretRecord{}, err
		}
	}
	b, err := decodeSecret(doc)
	if err != nil {
		return vault.SecretRecord{}, err
	}
	rec, err := b.record()
	if err != nil {
		return vault.SecretRecord{}, err
	}
	if version <= 0 {
		rec.Current = true
		return rec, nil
	}
	latest, err := r.LatestVersion(ctx, device, kind)
	rec.Current = err == nil && latest == rec.Version
	return rec, err
}

func (r *Repo) ListSecrets(ctx context.Context, device string) ([]vault.SecretRecord, error) {
	var out []vault.SecretRecord
	latest := map[string]int{}
	var after docstore.Cursor
	for {
		page, err := r.secrets.Find(ctx, docstore.Query{Filter: docstore.Eq("device", device), Limit: docstore.MaxLimit, After: after})
		if err != nil {
			return nil, err
		}
		for _, d := range page.Docs {
			b, err := decodeSecret(d)
			if err != nil {
				return nil, err
			}
			rec, err := b.record()
			if err != nil {
				return nil, err
			}
			rec.Sealed = "" // a listing never carries values
			if rec.Version > latest[rec.Kind] {
				latest[rec.Kind] = rec.Version
			}
			out = append(out, rec)
		}
		if page.Next == "" {
			break
		}
		after = page.Next
	}
	for i := range out {
		out[i].Current = out[i].Version == latest[out[i].Kind]
	}
	return out, nil
}

func (r *Repo) DeleteSecrets(ctx context.Context, device string) (int, error) {
	n := 0
	for {
		page, err := r.secrets.Find(ctx, docstore.Query{Filter: docstore.Eq("device", device), Limit: docstore.MaxLimit})
		if err != nil {
			return n, err
		}
		if len(page.Docs) == 0 {
			return n, nil
		}
		for _, d := range page.Docs {
			if err := r.secrets.Delete(ctx, d.ID, nil); err != nil && !errors.Is(err, docstore.ErrNotFound) {
				return n, err
			}
			n++
		}
	}
}

func (r *Repo) AppendAccess(ctx context.Context, a vault.Access) error {
	// The id starts with the clock in nanoseconds, so entries written within the same millisecond (the stored time's precision) still list in the order they were written: ties sort by id.
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	return r.putAccess(ctx, fmt.Sprintf("%016x", uint64(time.Now().UnixNano()))+hex.EncodeToString(rnd[:]), a)
}

func (r *Repo) putAccess(ctx context.Context, id string, a vault.Access) error {
	body, err := json.Marshal(accessBody{Device: a.Device, Kind: a.Kind, Action: a.Action, Who: a.Who, Reason: a.Reason, At: fmtTime(a.At)})
	if err != nil {
		return err
	}
	// Create only: an audit entry is never overwritten.
	_, err = r.audit.Put(ctx, id, body, docstore.PtrRev(0))
	return err
}

func (r *Repo) ListAccess(ctx context.Context, device string, limit int) ([]vault.Access, error) {
	page, err := r.audit.Find(ctx, docstore.Query{Filter: docstore.Eq("device", device), Sort: docstore.Sort{Path: "at", Desc: true}, Limit: limit})
	if err != nil {
		return nil, err
	}
	out := make([]vault.Access, 0, len(page.Docs))
	for _, d := range page.Docs {
		var b accessBody
		if err := json.Unmarshal(d.Body, &b); err != nil {
			return nil, fmt.Errorf("vault audit %s: %w", d.ID, err)
		}
		at, err := time.Parse(time.RFC3339Nano, b.At)
		if err != nil {
			return nil, fmt.Errorf("vault audit %s: %w", d.ID, err)
		}
		out = append(out, vault.Access{Device: b.Device, Kind: b.Kind, Action: b.Action, Who: b.Who, Reason: b.Reason, At: at.UTC()})
	}
	return out, nil
}

func decodeSecret(d docstore.Document) (secretBody, error) {
	var b secretBody
	if err := json.Unmarshal(d.Body, &b); err != nil {
		return b, fmt.Errorf("vault secret %s: %w", d.ID, err)
	}
	return b, nil
}

func (b secretBody) record() (vault.SecretRecord, error) {
	at, err := time.Parse(time.RFC3339Nano, b.CreatedAt)
	if err != nil {
		return vault.SecretRecord{}, fmt.Errorf("vault secret: created_at: %w", err)
	}
	return vault.SecretRecord{Device: b.Device, Kind: b.Kind, Version: b.Version, Sealed: b.Value, CreatedAt: at.UTC(), CreatedBy: b.CreatedBy}, nil
}

// ResealSecrets passes every stored secret version's value to fn, with its kind, and stores the value fn returns when it reports a change. A version that another writer changed in the
// meantime is left for the next run. It returns how many versions it changed.
func (r *Repo) ResealSecrets(ctx context.Context, fn func(kind, stored string) (string, bool, error)) (int, error) {
	n := 0
	var after docstore.Cursor
	for {
		page, err := r.secrets.Find(ctx, docstore.Query{Limit: docstore.MaxLimit, After: after})
		if err != nil {
			return n, err
		}
		for _, d := range page.Docs {
			b, err := decodeSecret(d)
			if err != nil {
				return n, err
			}
			out, changed, err := fn(b.Kind, b.Value)
			if err != nil {
				return n, fmt.Errorf("vault secret %s: %w", d.ID, err)
			}
			if !changed {
				continue
			}
			b.Value = out
			body, err := json.Marshal(b)
			if err != nil {
				return n, err
			}
			rev := d.Rev
			if _, err := r.secrets.Put(ctx, d.ID, body, &rev); err != nil {
				if errors.Is(err, docstore.ErrConflict) {
					continue
				}
				return n, err
			}
			n++
		}
		if page.Next == "" {
			return n, nil
		}
		after = page.Next
	}
}
