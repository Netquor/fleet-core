// Package vault keeps the secrets a device management server ends up holding about devices: FileVault recovery keys, recovery lock and firmware passwords, Activation Lock bypass codes.
// They are sealed with the tenant's key, kept with their history (the key before the last rotation is the one a locked-out person needs), and never read without a recorded reason.
package vault

import (
	"context"
	"crypto/rand"
	"errors"
	"math/big"
	"sort"
	"strings"
	"time"

	"github.com/netquor/fleetcore/fleetcore/seal"
)

// Kinds of secret.
const (
	FileVaultRecoveryKey   = "filevault-recovery-key"
	RecoveryLock           = "recovery-lock"
	FirmwarePassword       = "firmware-password"
	ActivationLockBypass   = "activation-lock-bypass"
	BootstrapTokenEscrowed = "bootstrap-token"
)

// Meta describes a stored secret without revealing it.
type Meta struct {
	Device    string    `json:"device"`
	Kind      string    `json:"kind"`
	Version   int       `json:"version"`
	Current   bool      `json:"current"`
	CreatedAt time.Time `json:"created_at"`
	CreatedBy string    `json:"created_by"`
}

// Access is one entry of the audit trail.
type Access struct {
	Device string    `json:"device"`
	Kind   string    `json:"kind"`
	Action string    `json:"action"` // stored, revealed
	Who    string    `json:"who"`
	Reason string    `json:"reason,omitempty"`
	At     time.Time `json:"at"`
}

// Store keeps the secrets and the audit trail. Sealing happens here, above the storage: the repository only ever holds sealed values.
// The repository is bound to one tenant when it is made, so nothing here names a tenant.
type Store struct {
	repo   Repository
	Sealer seal.Interface
	Now    func() time.Time
}

// NewStore returns a store over a repository (see vault/docstorage for the one built on the document port).
func NewStore(repo Repository) *Store { return &Store{repo: repo} }

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func purpose(kind string) string { return "vault." + kind }

// maxPutAttempts bounds the retries when another writer takes the version number first.
const maxPutAttempts = 8

// Put stores a new version of a secret and makes it the current one. by says who or what stored it.
func (s *Store) Put(ctx context.Context, device, kind, value, by string) (int, error) {
	sealed, err := seal.Put(s.Sealer, purpose(kind), []byte(value))
	if err != nil {
		return 0, err
	}
	for attempt := 0; attempt < maxPutAttempts; attempt++ {
		latest, err := s.repo.LatestVersion(ctx, device, kind)
		if err != nil {
			return 0, err
		}
		rec := SecretRecord{Device: device, Kind: kind, Version: latest + 1, Sealed: sealed, CreatedAt: s.now(), CreatedBy: by}
		err = s.repo.SaveSecret(ctx, rec)
		if errors.Is(err, ErrVersionTaken) {
			continue // a concurrent Put won this number: take the next
		}
		if err != nil {
			return 0, err
		}
		return rec.Version, s.audit(ctx, device, kind, "stored", by, "")
	}
	return 0, ErrVersionTaken
}

// Peek returns the current version of a secret for the server's own use (a workflow that needs the old key to rotate it). It is not audited: nothing a person sees comes through here.
func (s *Store) Peek(ctx context.Context, device, kind string) (string, bool, error) {
	rec, err := s.repo.LoadSecret(ctx, device, kind, 0)
	if errors.Is(err, ErrNotFound) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	b, err := seal.Get(s.Sealer, purpose(kind), rec.Sealed)
	return string(b), err == nil, err
}

// ErrNoReason is returned when a secret is asked for without saying why.
var ErrNoReason = errors.New("say why the secret is needed: it is recorded")

// Reveal returns a secret to a person (version 0: the current one), recording who asked and why.
func (s *Store) Reveal(ctx context.Context, device, kind string, version int, who, reason string) (string, *Meta, error) {
	if strings.TrimSpace(reason) == "" {
		return "", nil, ErrNoReason
	}
	rec, err := s.repo.LoadSecret(ctx, device, kind, version)
	if err != nil {
		return "", nil, err
	}
	// The access is recorded first: no record, no secret.
	if err := s.audit(ctx, device, kind, "revealed", who, reason); err != nil {
		return "", nil, err
	}
	b, err := seal.Get(s.Sealer, purpose(kind), rec.Sealed)
	meta := rec.Meta()
	return string(b), &meta, err
}

func (s *Store) audit(ctx context.Context, device, kind, action, who, reason string) error {
	return s.repo.AppendAccess(ctx, Access{Device: device, Kind: kind, Action: action, Who: who, Reason: reason, At: s.now()})
}

// Record writes an audit entry for a secret that lives elsewhere (the bootstrap token in the MDM storage).
func (s *Store) Record(ctx context.Context, device, kind, action, who, reason string) error {
	return s.audit(ctx, device, kind, action, who, reason)
}

// List returns what is stored for a device, without values: by kind, newest version first.
func (s *Store) List(ctx context.Context, device string) ([]Meta, error) {
	recs, err := s.repo.ListSecrets(ctx, device)
	if err != nil {
		return nil, err
	}
	out := make([]Meta, 0, len(recs))
	for _, r := range recs {
		out = append(out, r.Meta())
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Version > out[j].Version
	})
	return out, nil
}

// Audit returns the access trail of a device, newest first.
func (s *Store) Audit(ctx context.Context, device string, limit int) ([]Access, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	return s.repo.ListAccess(ctx, device, limit)
}

// Password makes a random password of n characters from letters and digits that cannot be misread.
func Password(n int) (string, error) {
	const alphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	out := make([]byte, n)
	for i := range out {
		j, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			return "", err
		}
		out[i] = alphabet[j.Int64()]
	}
	return string(out), nil
}

// DeleteDevice removes every secret stored for a device and records in the audit trail that it did (the trail itself stays). It reports how many versions went.
func (s *Store) DeleteDevice(ctx context.Context, device, who string) (int, error) {
	n, err := s.repo.DeleteSecrets(ctx, device)
	if err != nil {
		return n, err
	}
	if n > 0 {
		err = s.audit(ctx, device, "", "delete_device", who, "device removed")
	}
	return n, err
}

// resealer is what a repository offers to bring its stored secrets to the current key.
type resealer interface {
	ResealSecrets(ctx context.Context, fn func(kind, stored string) (string, bool, error)) (int, error)
}

// Rewrap seals every stored secret (every version) with the current key: values stored before sealing was on, and those under an older key. It reports how many versions it changed;
// run it again after rotating the master key until it reports none. Removing the old key before that makes the secrets still under it unreadable.
func (s *Store) Rewrap(ctx context.Context) (int, error) {
	if s.Sealer == nil {
		return 0, errors.New("no sealer configured")
	}
	r, ok := s.repo.(resealer)
	if !ok {
		return 0, errors.New("this repository cannot re-seal its secrets")
	}
	return r.ResealSecrets(ctx, func(kind, stored string) (string, bool, error) {
		return seal.Reseal(s.Sealer, purpose(kind), stored)
	})
}
