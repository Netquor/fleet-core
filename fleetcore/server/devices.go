package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/netquor/fleetcore/fleetcore/admin"
	"github.com/netquor/fleetcore/fleetcore/outbox"
)

// deviceEraser removes a device from every place that holds something about it. Each part is idempotent, so a call that fails half way is repeated until it succeeds.
type deviceEraser struct {
	// mdm removes the enrollments (device and user channels), the queue with its results, the certificate associations and the device records; it returns the enrollment IDs it removed.
	mdm func(ctx context.Context, id string) ([]string, error)
	// perEnrollment parts are called for the device ID and each enrollment ID that was removed.
	perEnrollment []func(ctx context.Context, id string) error
	// perDevice parts are called for the device ID only.
	perDevice []func(ctx context.Context, id string) error
}

func (e deviceEraser) erase(ctx context.Context, id string) error {
	ids, err := e.mdm(ctx, id)
	if err != nil {
		return err
	}
	all := append([]string{id}, ids...)
	seen := map[string]bool{}
	for _, one := range all {
		if seen[one] {
			continue
		}
		seen[one] = true
		for _, f := range e.perEnrollment {
			if err := f(ctx, one); err != nil {
				return err
			}
		}
	}
	for _, f := range e.perDevice {
		if err := f(ctx, id); err != nil {
			return err
		}
	}
	return nil
}

// deleteDevices answers DELETE /v1/devices/{id}: the device with its enrollments, queue, results, group memberships, declarations, workflow records and secrets. It answers 204 whether or
// not the device was known, so a caller can repeat it. Every other request goes to next.
func deleteDevices(e deviceEraser, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/v1/devices/")
		if r.Method != http.MethodDelete || !strings.HasPrefix(r.URL.Path, "/v1/devices/") || id == "" || strings.Contains(id, "/") {
			next.ServeHTTP(w, r)
			return
		}
		if err := e.erase(r.Context(), id); err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}

func whoIs(ctx context.Context) string { return admin.Who(ctx) }

// webhookStatus answers GET /v1/webhook/status: where events go and whether they are getting there.
func webhookStatus(o interface {
	Status(context.Context) (*outbox.Status, error)
}, url string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		st, err := o.Status(r.Context())
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
			return
		}
		_ = json.NewEncoder(w).Encode(struct {
			URL string `json:"url"`
			*outbox.Status
		}{url, st})
	})
}

// webhookDead answers GET /v1/webhook/dead (the events the receiver refused for good, without their contents) and POST /v1/webhook/dead/requeue (put them back in the queue).
func webhookDead(o interface {
	Dead(context.Context, int) ([]outbox.DeadEvent, error)
	RequeueDead(context.Context) (int, error)
}) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fail := func(err error) {
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": outbox.Describe(err)})
		}
		switch {
		case r.URL.Path == "/v1/webhook/dead" && r.Method == http.MethodGet:
			limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
			dead, err := o.Dead(r.Context(), limit)
			if err != nil {
				fail(err)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"dead": dead})
		case r.URL.Path == "/v1/webhook/dead/requeue" && r.Method == http.MethodPost:
			n, err := o.RequeueDead(r.Context())
			if err != nil {
				fail(err)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"requeued": n})
		case r.URL.Path == "/v1/webhook/dead" || r.URL.Path == "/v1/webhook/dead/requeue":
			w.Header().Set("Allow", map[bool]string{true: "GET", false: "POST"}[r.URL.Path == "/v1/webhook/dead"])
			w.WriteHeader(http.StatusMethodNotAllowed)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
}
