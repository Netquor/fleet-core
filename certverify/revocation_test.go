package certverify

import (
	"context"
	"crypto/x509"
	"errors"
	"testing"
)

type fakeRevocations struct {
	revoked map[string]bool
	err     error
}

func (f fakeRevocations) IsCertHashRevoked(_ context.Context, hash string) (bool, error) {
	return f.revoked[hash], f.err
}

func TestRevocationVerifier(t *testing.T) {
	cert := &x509.Certificate{Raw: []byte("x")}
	hash := func(*x509.Certificate) string { return "h" }
	ok := func(r fakeRevocations, next CertVerifier) error {
		return (&RevocationVerifier{Next: next, Revoked: r, Hash: hash}).Verify(context.Background(), cert)
	}
	if err := ok(fakeRevocations{}, nilErroringVerifier); err != nil {
		t.Errorf("a certificate nobody revoked: %v", err)
	}
	if err := ok(fakeRevocations{revoked: map[string]bool{"h": true}}, nilErroringVerifier); !errors.Is(err, ErrRevoked) {
		t.Errorf("a revoked certificate: %v", err)
	}
	if err := ok(fakeRevocations{err: errors.New("down")}, nilErroringVerifier); err == nil {
		t.Error("a lookup that fails must refuse")
	}
	if err := ok(fakeRevocations{}, errErroringVerifier); err == nil {
		t.Error("the chain check still applies")
	}
}
