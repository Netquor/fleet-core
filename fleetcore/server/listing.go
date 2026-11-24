package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/netquor/fleetcore/fleetcore/listing"
)

// commandLister adapts the storage to the command API's history listing.
type commandLister struct{ l listing.Lister }

func (c commandLister) ListCommands(ctx context.Context, requestType string, contents bool, after string, limit int) ([]map[string]any, string, error) {
	rows, next, err := c.l.ListCommands(ctx, requestType, contents, listing.Page{After: after, Limit: limit})
	if err != nil {
		return nil, "", err
	}
	b, _ := json.Marshal(rows)
	var out []map[string]any
	_ = json.Unmarshal(b, &out)
	return out, next, nil
}

// listingHandler serves enrollments and the command queue, in pages. Mount it with http.StripPrefix("/v1").
//
//	GET /enrollments?device=&type=&enabled=&cursor=&limit=
//	GET /enrollments/{id}
//	GET /enrollments/{id}/queue?status=pending|acknowledged|error|notnow&type=&include=result&cursor=&limit=
//	GET /queue?id=&status=&type=&command=&include=result&cursor=&limit=          the queue across enrollments (include=result adds each answer as the plist the device sent)
//	GET /queue/summary?id=&older_than=1h&limit=                   how many commands wait for an answer, how many for longer than older_than, and which enrollments those belong to
//	GET /enrollments/{id}/push-token                              the APNs token's state: whether there is one, its start, and whether APNs refused it (410 Unregistered, BadDeviceToken) at the last push
//	DELETE /enrollments/{id}/push-token                           forget the token and push magic (204): nothing is pushed for the enrollment until the device sends a new TokenUpdate
//
// pt may be nil: the push-token routes are then left out.
func listingHandler(l listing.Lister, pt listing.PushTokens) http.Handler {
	write := func(w http.ResponseWriter, code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	page := func(r *http.Request) listing.Page {
		n, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		return listing.Page{After: r.URL.Query().Get("cursor"), Limit: n}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /enrollments", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		f := listing.EnrollmentFilter{DeviceID: q.Get("device"), Type: q.Get("type")}
		if v := q.Get("enabled"); v != "" {
			b := v == "true" || v == "1"
			f.Enabled = &b
		}
		rows, next, err := l.ListEnrollments(r.Context(), f, page(r))
		if err != nil {
			write(w, 400, map[string]any{"error": err.Error()})
			return
		}
		write(w, 200, map[string]any{"enrollments": rows, "next": next})
	})
	mux.HandleFunc("GET /enrollments/{id}", func(w http.ResponseWriter, r *http.Request) {
		e, err := l.GetEnrollment(r.Context(), r.PathValue("id"))
		switch {
		case err != nil:
			write(w, 500, map[string]any{"error": err.Error()})
		case e == nil:
			write(w, 404, map[string]any{"error": "not found"})
		default:
			write(w, 200, e)
		}
	})
	queue := func(w http.ResponseWriter, r *http.Request, id string) {
		q := r.URL.Query()
		rows, next, err := l.ListQueue(r.Context(), listing.QueueFilter{ID: id, CommandUUID: q.Get("command"), Status: q.Get("status"), RequestType: q.Get("type"), IncludeResult: q.Get("include") == "result"}, page(r))
		if err != nil {
			write(w, 400, map[string]any{"error": err.Error()})
			return
		}
		write(w, 200, map[string]any{"queue": rows, "next": next})
	}
	mux.HandleFunc("GET /enrollments/{id}/queue", func(w http.ResponseWriter, r *http.Request) { queue(w, r, r.PathValue("id")) })
	mux.HandleFunc("GET /queue/summary", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		older := time.Hour
		if v := q.Get("older_than"); v != "" {
			d, err := time.ParseDuration(v)
			if err != nil || d < 0 {
				write(w, 400, map[string]any{"error": "older_than must be a duration such as 30m or 2h"})
				return
			}
			older = d
		}
		n, _ := strconv.Atoi(q.Get("limit"))
		sum, err := l.SummarizeQueue(r.Context(), q.Get("id"), older, n)
		if err != nil {
			write(w, 500, map[string]any{"error": err.Error()})
			return
		}
		write(w, 200, sum)
	})
	mux.HandleFunc("GET /queue", func(w http.ResponseWriter, r *http.Request) { queue(w, r, r.URL.Query().Get("id")) })
	if pt != nil {
		mux.HandleFunc("GET /enrollments/{id}/push-token", func(w http.ResponseWriter, r *http.Request) {
			t, err := pt.GetPushToken(r.Context(), r.PathValue("id"))
			switch {
			case err != nil:
				write(w, 500, map[string]any{"error": err.Error()})
			case t == nil:
				write(w, 404, map[string]any{"error": "not found"})
			default:
				write(w, 200, t)
			}
		})
		mux.HandleFunc("DELETE /enrollments/{id}/push-token", func(w http.ResponseWriter, r *http.Request) {
			found, err := pt.ClearPushToken(r.Context(), r.PathValue("id"))
			switch {
			case err != nil:
				write(w, 500, map[string]any{"error": err.Error()})
			case !found:
				write(w, 404, map[string]any{"error": "not found"})
			default:
				w.WriteHeader(204)
			}
		})
	}
	return mux
}
