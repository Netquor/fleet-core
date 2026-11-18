package storage

import (
	"context"
	"time"
)

// PushCertStore retrieves APNs push certificates.
type PushCertStore interface {
	// IsPushCertStale asks whether staleToken is stale or not.
	// The staleToken is returned from RetrievePushCert
	// and should turn stale (and return true) if the certificate has
	// changed—such as being renewed.
	IsPushCertStale(ctx context.Context, topic string, staleToken string) (bool, error)
	RetrievePushCert(ctx context.Context, topic string) (pemCert, pemKey []byte, staleToken string, err error)
}

// PushCertStorer stores APNs push certificates.
type PushCertStorer interface {
	// StorePushCert stores the PEM certificate and private key.
	// The APNs topic (UserID OID), which implementations will likely
	// need to use as a key, is decoded from the from the PEM certificate.
	StorePushCert(ctx context.Context, pemCert, pemKey []byte) error
}

// PushCertInfo describes a stored push certificate. The key is never part of it.
type PushCertInfo struct {
	Topic string
	// CertPEM is the certificate.
	CertPEM   []byte
	UpdatedAt time.Time
}

// PushCertManager finds and removes push certificates. The active certificate is the one stored last: its topic is what enrollment profiles carry.
type PushCertManager interface {
	// ActivePushCert returns the push certificate stored last; nil, nil when there is none.
	ActivePushCert(ctx context.Context) (*PushCertInfo, error)
	// PushCertInfo returns the certificate of a topic; nil, nil when there is none.
	PushCertInfo(ctx context.Context, topic string) (*PushCertInfo, error)
	// DeletePushCert removes the certificate and key of a topic; false when there was none.
	DeletePushCert(ctx context.Context, topic string) (bool, error)
}
