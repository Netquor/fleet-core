package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/netquor/fleetcore/fleetcore/blueprints"
	"github.com/netquor/fleetcore/fleetcore/identity"
)

const (
	// DefaultSCEPValidityDays is how long a device identity certificate lives when nothing is configured: five years. Nothing renews a certificate by itself (see docs/operations.md,
	// "Renewing device identity certificates"), so the lifetime is the period a device can run without being enrolled again.
	DefaultSCEPValidityDays = 1825
	// MaxSCEPValidityDays is the longest lifetime the server accepts: ten years, the lifetime of the CA it signs with.
	MaxSCEPValidityDays = 3650
)

// ValidateSCEPValidityDays checks a configured identity certificate lifetime: 0 stands for the default, otherwise whole days from 1 to MaxSCEPValidityDays.
func ValidateSCEPValidityDays(days int) error {
	if days < 0 || days > MaxSCEPValidityDays {
		return fmt.Errorf("the identity certificate lifetime must be 1 to %d days (0 or unset means %d), not %d", MaxSCEPValidityDays, DefaultSCEPValidityDays, days)
	}
	return nil
}

const (
	defaultExpiringWithin = 30 * 24 * time.Hour
	maxExpiringWithin     = 10 * 365 * 24 * time.Hour
)

// expiringCertificates answers GET /v1/certificates/expiring?within=720h&limit=100: the devices whose identity certificate expires within the period (default 720h, thirty days) or has
// expired already, the soonest first. A device that expired is refused at its next request, so it comes first. device describes the device when it is known.
func expiringCertificates(dir identity.Directory, device func(ctx context.Context, id string) (*blueprints.Device, error)) http.Handler {
	type deviceRef struct {
		ID       string    `json:"id"`
		UDID     string    `json:"udid,omitempty"`
		Serial   string    `json:"serial,omitempty"`
		Name     string    `json:"name,omitempty"`
		Platform string    `json:"platform,omitempty"`
		LastSeen time.Time `json:"last_seen,omitempty"`
	}
	type row struct {
		identity.Cert
		Device *deviceRef `json:"device,omitempty"`
	}
	write := func(w http.ResponseWriter, code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			write(w, http.StatusMethodNotAllowed, map[string]any{"error": "use GET"})
			return
		}
		q := r.URL.Query()
		within := defaultExpiringWithin
		if v := q.Get("within"); v != "" {
			d, err := time.ParseDuration(v)
			if err != nil || d <= 0 || d > maxExpiringWithin {
				write(w, http.StatusBadRequest, map[string]any{"error": "within must be a duration such as 720h (hours; at most 87600h)"})
				return
			}
			within = d
		}
		limit := 100
		if v := q.Get("limit"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > 1000 {
				write(w, http.StatusBadRequest, map[string]any{"error": "limit must be 1 to 1000"})
				return
			}
			limit = n
		}
		certs, total, err := dir.Expiring(r.Context(), within, limit)
		if err != nil {
			write(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		rows := make([]row, len(certs))
		for i, c := range certs {
			rows[i].Cert = c
			if d, err := device(r.Context(), c.EnrollmentID); err == nil && d != nil {
				rows[i].Device = &deviceRef{ID: d.ID, UDID: d.UDID, Serial: d.Serial, Name: d.Name, Platform: d.Platform, LastSeen: d.LastSeen}
			} else if err != nil && !errors.Is(err, blueprints.ErrNotFound) {
				write(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
		}
		write(w, http.StatusOK, map[string]any{"within": within.String(), "total": total, "certificates": rows})
	})
}
