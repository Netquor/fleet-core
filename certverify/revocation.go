package certverify

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
)

// ErrRevoked is returned for a certificate that was revoked (its device was deleted).
var ErrRevoked = errors.New("certificate revoked")

// Revocations answers whether a certificate, named by its hash, was revoked.
type Revocations interface {
	IsCertHashRevoked(ctx context.Context, hash string) (bool, error)
}

// RevocationVerifier refuses revoked certificates and otherwise defers to Next. A lookup that fails refuses the request too (the MDM cannot work without its database anyway).
type RevocationVerifier struct {
	Next    CertVerifier
	Revoked Revocations
	Hash    func(*x509.Certificate) string
}

// Verify checks the certificate with Next, then looks it up in the revocations.
func (v *RevocationVerifier) Verify(ctx context.Context, cert *x509.Certificate) error {
	if err := v.Next.Verify(ctx, cert); err != nil {
		return err
	}
	revoked, err := v.Revoked.IsCertHashRevoked(ctx, v.Hash(cert))
	if err != nil {
		return fmt.Errorf("checking revocation: %w", err)
	}
	if revoked {
		return ErrRevoked
	}
	return nil
}
