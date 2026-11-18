package vault

import (
	"context"
	"errors"
	"time"
)

// Errors of the storage port. Adapters return these (wrapped is fine); callers test with errors.Is.
var (
	// ErrNotFound: no such secret (or version).
	ErrNotFound = errors.New("vault: not found")
	// ErrVersionTaken: SaveSecret found the version already stored (another writer was first).
	ErrVersionTaken = errors.New("vault: that version of the secret is already stored")
)

// SecretRecord is one stored version of a secret as the repository holds it. Sealed is the sealed value: the repository never sees a secret in the clear.
type SecretRecord struct {
	Device    string
	Kind      string
	Version   int
	Sealed    string
	CreatedAt time.Time
	CreatedBy string
	// Current is set by the repository on load and list: true for the highest stored version of (Device, Kind). It is not stored.
	Current bool
}

// Meta is the record without its value.
func (r SecretRecord) Meta() Meta {
	return Meta{Device: r.Device, Kind: r.Kind, Version: r.Version, Current: r.Current, CreatedAt: r.CreatedAt, CreatedBy: r.CreatedBy}
}

// Repository is the storage port of the vault, in the vault's own terms. An implementation is bound to one tenant when it is made and never reaches another tenant's data: nothing here takes a tenant.
// Implementations keep what they are given: sealing and opening are the Store's job.
type Repository interface {
	// SaveSecret stores rec as a new version. A second save of the same (Device, Kind, Version) fails with ErrVersionTaken and changes nothing.
	SaveSecret(ctx context.Context, rec SecretRecord) error
	// LoadSecret returns one version of a secret, with Current set. Version 0 is the highest stored version. ErrNotFound when there is none.
	LoadSecret(ctx context.Context, device, kind string, version int) (SecretRecord, error)
	// LatestVersion returns the highest stored version of (device, kind), 0 when there is none.
	LatestVersion(ctx context.Context, device, kind string) (int, error)
	// ListSecrets returns every stored version of every secret of a device, with Current set. The order is not specified.
	ListSecrets(ctx context.Context, device string) ([]SecretRecord, error)
	// DeleteSecrets removes every version of every secret of a device and reports how many versions that was. The audit trail stays. Deleting what is not there is not an error.
	DeleteSecrets(ctx context.Context, device string) (int, error)
	// AppendAccess adds an entry to the audit trail. Entries are never changed or removed.
	AppendAccess(ctx context.Context, a Access) error
	// ListAccess returns the device's audit entries, newest first, at most limit (limit is 1 to 1000).
	ListAccess(ctx context.Context, device string, limit int) ([]Access, error)
}
