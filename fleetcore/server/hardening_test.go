package server

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/netquor/fleetcore/fleetcore/seal"
	"github.com/netquor/fleetcore/storage/mongodb"
	"go.mongodb.org/mongo-driver/v2/bson"
)

// An expired push certificate would become the active one (its topic goes into every enrollment profile) and Apple would refuse every push made with it.
func TestPushCertificateExpiredIsRefused(t *testing.T) {
	l := newLifecycle(t, "fleetcore_pushcert_expired_test")
	code, b, _ := l.do("PUT", "/v1/pushcert", string(newPushCert(t, "com.apple.mgmt.External.old", time.Now().Add(-time.Hour))), true)
	if code != http.StatusBadRequest || !strings.Contains(b, "expired") {
		t.Fatalf("an expired certificate: %d %s", code, b)
	}
	if code, _, _ := l.do("GET", "/v1/pushcert", "", true); code != http.StatusNotFound {
		t.Errorf("the expired certificate was stored: %d", code)
	}
}

func TestReadyz(t *testing.T) {
	l := newLifecycle(t, "fleetcore_readyz_test")
	if code, b, _ := l.do("GET", "/readyz", "", false); code != 200 || b != "ready" {
		t.Errorf("/readyz: %d %s", code, b)
	}
}

// Ten wrong enrollment codes from one address close the enrollment page to it for the rest of the minute.
func TestEnrollmentCodeGuessesAreLimited(t *testing.T) {
	l := newLifecycle(t, "fleetcore_codeguess_test")
	l.cfg.EnrollAuthorize = func(r *http.Request) error {
		if r.URL.Query().Get("code") == "right" {
			return nil
		}
		return errors.New("an enrollment code is required")
	}
	l.restart()
	l.do("PUT", "/v1/pushcert", string(newPushCert(t, "com.apple.mgmt.External.cc", time.Now().Add(48*time.Hour))), true)
	for i := 0; i < 10; i++ {
		if code, _, _ := l.do("GET", "/enroll?code=wrong", "", false); code != http.StatusForbidden {
			t.Fatalf("guess %d: %d", i+1, code)
		}
	}
	code, _, h := l.do("GET", "/enroll?code=wrong", "", false)
	if code != http.StatusTooManyRequests || h.Get("Retry-After") == "" {
		t.Errorf("the eleventh guess: %d, Retry-After %q", code, h.Get("Retry-After"))
	}
	// the address stays closed even for the right code until the window ends
	if code, _, _ := l.do("GET", "/enroll?code=right", "", false); code != http.StatusTooManyRequests {
		t.Errorf("the right code from a blocked address: %d", code)
	}
}

// SCEP asks for no login, so one address may only send so many requests a minute.
func TestSCEPRequestsPerAddressAreLimited(t *testing.T) {
	l := newLifecycle(t, "fleetcore_scep_limit_test")
	l.cfg.SCEPRateLimit = 3
	l.restart()
	for i := 0; i < 3; i++ {
		if code, _, _ := l.do("GET", "/scep?operation=GetCACaps", "", false); code != http.StatusOK {
			t.Fatalf("request %d: %d", i+1, code)
		}
	}
	code, _, h := l.do("GET", "/scep?operation=GetCACaps", "", false)
	if code != http.StatusTooManyRequests || h.Get("Retry-After") == "" {
		t.Errorf("the fourth request: %d, Retry-After %q", code, h.Get("Retry-After"))
	}
}

// Thirty wrong logins from one address close the management API to it for the rest of the minute, the right key included.
func TestWrongLoginsAreLimited(t *testing.T) {
	l := newLifecycle(t, "fleetcore_login_limit_test")
	for i := 0; i < 30; i++ {
		if code, _, _ := l.do("GET", "/v1/pushcert", "", false); code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d", i+1, code)
		}
	}
	if code, _, h := l.do("GET", "/v1/pushcert", "", false); code != http.StatusTooManyRequests || h.Get("Retry-After") == "" {
		t.Errorf("the next attempt: %d, Retry-After %q", code, h.Get("Retry-After"))
	}
	if code, _, _ := l.do("GET", "/v1/pushcert", "", true); code != http.StatusTooManyRequests {
		t.Errorf("the right key from a blocked address: %d", code)
	}
}

// The CA key follows the tenant's key: stored plain by an earlier version it is sealed at the next start, and a rotation (-rekey) moves it, the vault, and the other sealed stores to the new key
// so the old one can be removed.
func TestRotationReachesEverythingSealed(t *testing.T) {
	l := newLifecycle(t, "fleetcore_rotation_test")
	l.cfg.CAPass = ""
	l.cfg.Sealer = nil
	if err := l.db.Collection("pki_ca").Drop(l.ctx); err != nil { // newLifecycle made one under a passphrase
		t.Fatal(err)
	}
	l.restart() // the CA is made with no key at all: stored plain, as before
	caKey := func() string {
		var d struct {
			Key string `bson:"key"`
		}
		if err := l.db.Collection("pki_ca").FindOne(l.ctx, bson.D{}).Decode(&d); err != nil {
			t.Fatal(err)
		}
		return d.Key
	}
	if !strings.HasPrefix(caKey(), "plain:") {
		t.Fatalf("expected the CA key to start plain, got %.8s", caKey())
	}
	ka, kb := make([]byte, 32), make([]byte, 32)
	for i := range ka {
		ka[i], kb[i] = byte(i+1), byte(100+i)
	}
	ringA, _ := seal.NewKeyring(ka)
	ringBA, _ := seal.NewKeyring(kb, ka)

	useKey := func(s seal.Interface) {
		l.cfg.Sealer = s
		st, err := mongodb.New(l.ctx, mongodb.WithClient(l.db.Client()), mongodb.WithDatabase(l.db.Name()), mongodb.WithSealer(s))
		if err != nil {
			t.Fatal(err)
		}
		l.cfg.Storage = st
		l.restart()
	}
	useKey(ringA.For("")) // first start with a key: the plain CA key is sealed
	if k := caKey(); !strings.HasPrefix(k, "s1.") {
		t.Fatalf("the CA key was not sealed at start: %.8s", k)
	}
	ca1 := l.srv.CAPool.Subjects()
	if _, err := l.srv.vault.Put(l.ctx, "dev1", "bootstrap", "secret-value", "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := l.srv.vpp.Rewrap(l.ctx); err != nil {
		t.Fatal(err)
	}

	// rotate: new key first, old second
	useKey(ringBA.For(""))
	res, err := l.srv.Rekey(l.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res["vault"] != 1 {
		t.Errorf("the rekey did not reach the vault: %v", res)
	}
	// the CA key moves to the new key as soon as the server starts with it
	if k := caKey(); !strings.HasPrefix(k, "s1."+seal.KeyID(kb)+".") {
		t.Errorf("the CA key is not under the new key: %.20s", k)
	}
	if res, err = l.srv.Rekey(l.ctx); err != nil || res["ca key"] != 0 || res["vault"] != 0 {
		t.Errorf("a second rekey still changed things: %v %v", res, err)
	}

	// the old key is removed: everything still opens
	ringB, _ := seal.NewKeyring(kb)
	useKey(ringB.For(""))
	v, ok, err := l.srv.vault.Peek(l.ctx, "dev1", "bootstrap")
	if err != nil || !ok || v != "secret-value" {
		t.Errorf("the vault after the old key was removed: %q %v %v", v, ok, err)
	}
	if got := l.srv.CAPool.Subjects(); len(got) != len(ca1) {
		t.Errorf("the CA changed across the rotation")
	}
}
