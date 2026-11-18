package vault_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/netquor/fleetcore/docstore"
	docmongo "github.com/netquor/fleetcore/docstore/mongo"
	docpg "github.com/netquor/fleetcore/docstore/postgres"
	"github.com/netquor/fleetcore/fleetcore/seal"
	"github.com/netquor/fleetcore/fleetcore/vault"
	"github.com/netquor/fleetcore/fleetcore/vault/docstorage"
)

// backends is the table every vault test runs over: the same tests, the same port, each database.
var backends = []struct {
	name    string
	env     string
	factory docstore.Factory
}{
	{"mongo", docmongo.TestURIEnv, docmongo.Factory},
	{"postgres", docpg.TestURLEnv, docpg.Factory},
}

func eachBackend(t *testing.T, fn func(t *testing.T, be docstore.Backend)) {
	for _, b := range backends {
		t.Run(b.name, func(t *testing.T) {
			if os.Getenv(b.env) == "" {
				t.Skipf("%s not set", b.env)
			}
			fn(t, b.factory(t, docstorage.Specs()...))
		})
	}
}

func newStore(t *testing.T, be docstore.Backend, tenant string, ring *seal.Keyring) *vault.Store {
	t.Helper()
	repo, err := docstorage.New(be, tenant)
	if err != nil {
		t.Fatal(err)
	}
	s := vault.NewStore(repo)
	s.Sealer = ring.For(tenant)
	return s
}

func TestVault(t *testing.T) {
	eachBackend(t, func(t *testing.T, be docstore.Backend) {
		ctx := context.Background()
		ring, _ := seal.NewKeyring(bytes.Repeat([]byte{3}, 32))
		a := newStore(t, be, "acme", ring)
		b := newStore(t, be, "globex", ring)

		if v, err := a.Put(ctx, "mac1", vault.FileVaultRecoveryKey, "AAAA-BBBB-CCCC-DDDD", "operator"); err != nil || v != 1 {
			t.Fatalf("%d %v", v, err)
		}
		if v, _ := a.Put(ctx, "mac1", vault.FileVaultRecoveryKey, "EEEE-FFFF-GGGG-HHHH", "rotation"); v != 2 {
			t.Errorf("second version %d", v)
		}
		// the database holds no secret in the clear
		st, _ := be.Store("acme")
		coll, _ := st.Collection(docstorage.SecretsCollection)
		page, err := coll.Find(ctx, docstore.Query{})
		if err != nil {
			t.Fatal(err)
		}
		var raw []byte
		for _, d := range page.Docs {
			raw = append(raw, d.Body...)
		}
		if len(page.Docs) != 2 || strings.Contains(string(raw), "AAAA") || strings.Contains(string(raw), "EEEE") {
			t.Errorf("secrets are readable in the database: %s", raw)
		}
		// listing shows no values
		metas, _ := a.List(ctx, "mac1")
		if len(metas) != 2 || metas[0].Version != 2 || !metas[0].Current || metas[1].Current {
			t.Errorf("list: %+v", metas)
		}
		if j, _ := json.Marshal(metas); strings.Contains(string(j), "value") {
			t.Errorf("list carries a value: %s", j)
		}
		// the server can use the current secret; a person cannot see it without a reason
		if v, ok, _ := a.Peek(ctx, "mac1", vault.FileVaultRecoveryKey); !ok || v != "EEEE-FFFF-GGGG-HHHH" {
			t.Errorf("peek: %q", v)
		}
		if _, ok, err := a.Peek(ctx, "mac1", vault.RecoveryLock); ok || err != nil {
			t.Errorf("peek of nothing: %v %v", ok, err)
		}
		if _, _, err := a.Reveal(ctx, "mac1", vault.FileVaultRecoveryKey, 0, "alice", "  "); err != vault.ErrNoReason {
			t.Errorf("reveal without a reason: %v", err)
		}
		if audit, _ := a.Audit(ctx, "mac1", 10); len(audit) != 2 {
			t.Errorf("a refused reveal must not be audited as a reveal: %+v", audit)
		}
		val, meta, err := a.Reveal(ctx, "mac1", vault.FileVaultRecoveryKey, 0, "alice", "locked out, ticket 4711")
		if err != nil || val != "EEEE-FFFF-GGGG-HHHH" || meta.Version != 2 || !meta.Current {
			t.Fatalf("reveal: %q %v", val, err)
		}
		// the previous version is the one a Mac that did not take the rotation still needs
		old, m1, _ := a.Reveal(ctx, "mac1", vault.FileVaultRecoveryKey, 1, "alice", "older key")
		if old != "AAAA-BBBB-CCCC-DDDD" || m1.Current || m1.CreatedBy != "operator" {
			t.Errorf("version 1: %q %+v", old, m1)
		}
		if _, _, err := a.Reveal(ctx, "mac1", vault.FileVaultRecoveryKey, 9, "alice", "nope"); !errors.Is(err, vault.ErrNotFound) {
			t.Errorf("a version that does not exist: %v", err)
		}
		audit, _ := a.Audit(ctx, "mac1", 10)
		if len(audit) != 4 || audit[0].Action != "revealed" || audit[0].Who != "alice" || audit[0].Reason != "older key" || audit[3].Action != "stored" || audit[3].Who != "operator" {
			t.Errorf("audit: %+v", audit)
		}
		if two, _ := a.Audit(ctx, "mac1", 2); len(two) != 2 || two[0].Reason != "older key" {
			t.Errorf("limit: %+v", two)
		}
		// another tenant sees none of it
		if _, _, err := b.Reveal(ctx, "mac1", vault.FileVaultRecoveryKey, 0, "bob", "curious"); err == nil {
			t.Error("another tenant revealed a secret")
		}
		if m, _ := b.List(ctx, "mac1"); len(m) != 0 {
			t.Errorf("another tenant lists %+v", m)
		}
		if au, _ := b.Audit(ctx, "mac1", 10); len(au) != 0 {
			t.Errorf("another tenant reads the audit trail: %+v", au)
		}
		if v, _ := b.Put(ctx, "mac1", vault.FileVaultRecoveryKey, "own", "x"); v != 1 {
			t.Errorf("another tenant's first version is %d", v)
		}
		// and an altered or moved value does not open
		otherKey := newStore(t, be, "acme", ring)
		otherKey.Sealer = ring.For("globex")
		if _, _, err := otherKey.Reveal(ctx, "mac1", vault.FileVaultRecoveryKey, 0, "x", "y"); err == nil {
			t.Error("a secret opened under another tenant's key")
		}
	})
}

func TestVaultKindsAndDevices(t *testing.T) {
	eachBackend(t, func(t *testing.T, be docstore.Backend) {
		ctx := context.Background()
		ring, _ := seal.NewKeyring(bytes.Repeat([]byte{4}, 32))
		s := newStore(t, be, "acme", ring)
		// names with separators and slashes stay apart
		for _, c := range []struct{ dev, kind string }{{"a/b", "c"}, {"a", "b/c"}, {"a\x1eb", "c"}, {"mac2", vault.RecoveryLock}} {
			if v, err := s.Put(ctx, c.dev, c.kind, "v-"+c.dev+"|"+c.kind, "t"); err != nil || v != 1 {
				t.Fatalf("%q %q: %d %v", c.dev, c.kind, v, err)
			}
		}
		if got, _, _ := s.Peek(ctx, "a/b", "c"); got != "v-a/b|c" {
			t.Errorf("%q", got)
		}
		if got, _, _ := s.Peek(ctx, "a", "b/c"); got != "v-a|b/c" {
			t.Errorf("%q", got)
		}
		s.Put(ctx, "mac2", vault.FirmwarePassword, "fw", "t")
		s.Put(ctx, "mac2", vault.RecoveryLock, "rl2", "t")
		metas, _ := s.List(ctx, "mac2")
		if len(metas) != 3 || metas[0].Kind != vault.FirmwarePassword || !metas[0].Current || metas[1].Kind != vault.RecoveryLock || metas[1].Version != 2 || !metas[1].Current || metas[2].Current {
			t.Errorf("one current version per kind: %+v", metas)
		}
		// a note about a secret that lives elsewhere
		if err := s.Record(ctx, "mac2", vault.BootstrapTokenEscrowed, "revealed", "alice", "why"); err != nil {
			t.Fatal(err)
		}
		if au, _ := s.Audit(ctx, "mac2", 1); len(au) != 1 || au[0].Kind != vault.BootstrapTokenEscrowed || au[0].Reason != "why" {
			t.Errorf("record: %+v", au)
		}
		// a deployment without a tenant id
		solo := newStore(t, be, "", ring)
		solo.Sealer = nil
		if _, err := solo.Put(ctx, "m", vault.RecoveryLock, "x", "t"); err != nil {
			t.Fatal(err)
		}
		if got, ok, _ := solo.Peek(ctx, "m", vault.RecoveryLock); !ok || got != "x" {
			t.Errorf("no tenant: %q", got)
		}
	})
}

func TestVaultConcurrentPuts(t *testing.T) {
	eachBackend(t, func(t *testing.T, be docstore.Backend) {
		ctx := context.Background()
		ring, _ := seal.NewKeyring(bytes.Repeat([]byte{5}, 32))
		s := newStore(t, be, "acme", ring)
		const n = 6
		versions := make([]int, n)
		errs := make([]error, n)
		var wg sync.WaitGroup
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				versions[i], errs[i] = s.Put(ctx, "mac", vault.RecoveryLock, "pw", "t")
			}()
		}
		wg.Wait()
		seen := map[int]bool{}
		for i := range versions {
			if errs[i] != nil {
				t.Fatalf("put %d: %v", i, errs[i])
			}
			if seen[versions[i]] {
				t.Errorf("version %d handed out twice: %v", versions[i], versions)
			}
			seen[versions[i]] = true
		}
		metas, _ := s.List(ctx, "mac")
		cur := 0
		for _, m := range metas {
			if m.Current {
				cur++
			}
		}
		if len(metas) != n || cur != 1 || metas[0].Version != n {
			t.Errorf("after %d concurrent puts: %+v", n, metas)
		}
	})
}

func TestVaultNow(t *testing.T) {
	eachBackend(t, func(t *testing.T, be docstore.Backend) {
		ctx := context.Background()
		ring, _ := seal.NewKeyring(bytes.Repeat([]byte{6}, 32))
		s := newStore(t, be, "acme", ring)
		at := time.Date(2026, 3, 4, 5, 6, 7, 123000000, time.UTC)
		s.Now = func() time.Time { return at }
		s.Put(ctx, "mac", vault.RecoveryLock, "pw", "t")
		m, _ := s.List(ctx, "mac")
		au, _ := s.Audit(ctx, "mac", 5)
		if len(m) != 1 || !m[0].CreatedAt.Equal(at) || len(au) != 1 || !au[0].At.Equal(at) {
			t.Errorf("%+v %+v", m, au)
		}
	})
}

func TestPassword(t *testing.T) {
	a, _ := vault.Password(16)
	b, _ := vault.Password(16)
	if len(a) != 16 || a == b || strings.ContainsAny(a, "0O1lI") {
		t.Errorf("%q %q", a, b)
	}
}

// Removing a device removes its secrets (every version, every kind) on each backend, leaves other devices and tenants alone, keeps the audit trail and notes the removal in it.
func TestDeleteDevice(t *testing.T) {
	eachBackend(t, func(t *testing.T, be docstore.Backend) {
		ctx := context.Background()
		ring, _ := seal.NewKeyring(bytes.Repeat([]byte{4}, 32))
		a := newStore(t, be, "acme", ring)
		b := newStore(t, be, "globex", ring)
		for _, dev := range []string{"mac1", "mac2"} {
			a.Put(ctx, dev, vault.FileVaultRecoveryKey, "one", "op")
			a.Put(ctx, dev, vault.FileVaultRecoveryKey, "two", "op")
			a.Put(ctx, dev, vault.RecoveryLock, "three", "op")
		}
		b.Put(ctx, "mac1", vault.FileVaultRecoveryKey, "other tenant", "op")
		n, err := a.DeleteDevice(ctx, "mac1", "admin")
		if err != nil || n != 3 {
			t.Fatalf("deleted %d: %v", n, err)
		}
		if l, _ := a.List(ctx, "mac1"); len(l) != 0 {
			t.Errorf("secrets left: %v", l)
		}
		if l, _ := a.List(ctx, "mac2"); len(l) != 3 {
			t.Errorf("another device lost secrets: %v", l)
		}
		if l, _ := b.List(ctx, "mac1"); len(l) != 1 {
			t.Errorf("another tenant lost secrets: %v", l)
		}
		au, _ := a.Audit(ctx, "mac1", 50)
		if len(au) == 0 || au[0].Action != "delete_device" || au[0].Who != "admin" {
			t.Errorf("audit trail: %+v", au)
		}
		if n, err := a.DeleteDevice(ctx, "mac1", "admin"); err != nil || n != 0 {
			t.Errorf("again: %d %v", n, err)
		}
	})
}
