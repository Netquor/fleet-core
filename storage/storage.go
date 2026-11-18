// Package storage defines interfaces, types, data, and helpers related
// to storage and retrieval for MDM enrollments and commands.
package storage

import (
	"context"
	"errors"
)

// ErrDeviceChannelOnly is returned when storage operations are only possible on the device MDM channel.
var ErrDeviceChannelOnly = errors.New("operation supported on device channel only")

// AllStorage represents all required storage by fleetcore.
type AllStorage interface {
	ServiceStore
	PushStore
	PushCertStore
	CommandEnqueuer
	CertAuthStore
	CertAuthRetriever
	TokenUpdateTallyStore
	PushCertStorer
	PushCertManager
	DeviceEraser
}

// ServiceStore stores & retrieves both command and check-in data.
type ServiceStore interface {
	CheckinStore
	CommandAndReportResultsStore
	BootstrapTokenStore
}

// DeviceEraser removes a device with everything stored for it.
type DeviceEraser interface {
	// DeleteDevice removes the device's enrollments (device and user channels), queue entries and results, certificate associations and records. It returns the IDs of the enrollments
	// it removed, none when the device was not there. Running it again is harmless.
	DeleteDevice(ctx context.Context, id string) ([]string, error)
}
