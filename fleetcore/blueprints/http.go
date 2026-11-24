package blueprints

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/micromdm/plist"
	"github.com/netquor/fleetcore/fleetcore/applicability"
	"github.com/netquor/fleetcore/fleetcore/ddm"
	"github.com/netquor/fleetcore/fleetcore/identity"
	"github.com/netquor/fleetcore/fleetcore/osreleases"
	"github.com/netquor/fleetcore/fleetcore/schemas"
	"go.mongodb.org/mongo-driver/v2/bson"
)

// API is the management API for blueprints, groups, devices, platform applicability, Apple schemas and OS releases. Authentication is the caller's.
type API struct {
	Engine          *Engine
	Applicability   *applicability.Registry
	OSReleases      *osreleases.Refresher
	SchemaRefresher *schemas.Refresher
	// ResolveApp finds the bundle identifier of an App Store app, for items that give only its number. Nil: the item must carry it.
	ResolveApp func(ctx context.Context, adamID string) (bundleID string, err error)
	// Identities finds when each device's identity certificate expires (see package identity). Nil: the device records carry no certificate.
	Identities IdentityLookup
}

// IdentityLookup returns the current identity certificate of each device, by device ID; a device without one is left out.
type IdentityLookup interface {
	ForEnrollments(ctx context.Context, ids []string) (map[string]identity.Cert, error)
}

// DeviceView is a device as the API shows it: the record, and when its identity certificate expires (omitted when it is not known).
type DeviceView struct {
	Device
	IdentityCertificate *identity.Cert `json:"identity_certificate,omitempty"`
}

// views attaches the identity certificates to a page of devices. A failed lookup shows the devices without them: the record is the answer, the certificate is a detail.
func (a *API) views(ctx context.Context, ds []Device) []DeviceView {
	out := make([]DeviceView, len(ds))
	for i, d := range ds {
		out[i].Device = d
	}
	if a.Identities == nil || len(ds) == 0 {
		return out
	}
	ids := make([]string, len(ds))
	for i, d := range ds {
		ids[i] = d.ID
	}
	certs, err := a.Identities.ForEnrollments(ctx, ids)
	if err != nil {
		return out
	}
	for i := range out {
		if c, ok := certs[out[i].ID]; ok {
			c := c
			out[i].IdentityCertificate = &c
		}
	}
	return out
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// pageSize reads a limit parameter: 100 by default, at most 1000.
func pageSize(raw string) int {
	n, _ := strconv.Atoi(raw)
	if n <= 0 || n > 1000 {
		return 100
	}
	return n
}

// pageSizeOr is pageSize with another default.
func pageSizeOr(raw string, def int) int {
	if n, _ := strconv.Atoi(raw); n > 0 && n <= 1000 {
		return n
	}
	return def
}

func fail(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"error": msg})
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<20)).Decode(v); err != nil {
		fail(w, 400, "the body is not valid JSON: "+err.Error())
		return false
	}
	return true
}

func storeErr(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrNotFound) {
		fail(w, 404, "not found")
		return
	}
	fail(w, 500, err.Error())
}

// Handler returns the routes, relative to a mount point (mount with http.StripPrefix("/v1", ...)).
func (a *API) Handler() http.Handler {
	e := a.Engine
	st := e.Store
	mux := http.NewServeMux()

	// ---- importing devices from another MDM or an inventory sheet ----
	// POST /devices/import takes JSON {"devices":[{serial,name,user,groups,tags}], "create_groups":true} or a CSV (Content-Type text/csv) with a header row, where columns= maps
	// fields to headers (columns=serial:Serial Number,name:Computer Name) and source= labels the records. It records what to do for each serial number when the device enrolls here
	// (name, static groups, tags), and does it now for devices that already have.
	mux.HandleFunc("POST /devices/import", func(w http.ResponseWriter, r *http.Request) {
		var rows []Expected
		createGroups := r.URL.Query().Get("create_groups") == "true"
		source := r.URL.Query().Get("source")
		if strings.HasPrefix(r.Header.Get("Content-Type"), "text/csv") {
			cols := map[string]string{}
			for _, pair := range strings.Split(r.URL.Query().Get("columns"), ",") {
				if k, v, ok := strings.Cut(pair, ":"); ok {
					cols[strings.TrimSpace(k)] = strings.TrimSpace(v)
				}
			}
			var err error
			if rows, err = ParseCSV(http.MaxBytesReader(w, r.Body, 32<<20), cols, source); err != nil {
				fail(w, 422, err.Error())
				return
			}
		} else {
			var req struct {
				Devices      []Expected `json:"devices"`
				CreateGroups bool       `json:"create_groups"`
				Source       string     `json:"source"`
			}
			if !decode(w, r, &req) {
				return
			}
			rows, createGroups = req.Devices, createGroups || req.CreateGroups
			for i := range rows {
				if rows[i].Source == "" {
					rows[i].Source = req.Source
				}
			}
		}
		if len(rows) == 0 {
			fail(w, 422, "there are no devices in the import")
			return
		}
		res, err := st.Import(r.Context(), rows, createGroups)
		if err != nil {
			fail(w, 500, err.Error())
			return
		}
		e.Invalidate()
		writeJSON(w, 200, res)
	})
	mux.HandleFunc("GET /devices/expected", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		n := pageSize(q.Get("limit"))
		after := q.Get("cursor")
		if after == "" {
			after = q.Get("after") // the older name
		}
		list, err := st.ListExpected(r.Context(), after, n+1)
		if err != nil {
			fail(w, 500, err.Error())
			return
		}
		next := ""
		if len(list) > n {
			list = list[:n]
			next = list[n-1].Serial
		}
		writeJSON(w, 200, map[string]any{"devices": list, "next": next})
	})
	mux.HandleFunc("DELETE /devices/expected/{serial}", func(w http.ResponseWriter, r *http.Request) {
		if err := st.DeleteExpected(r.Context(), r.PathValue("serial")); err != nil {
			fail(w, 500, err.Error())
			return
		}
		w.WriteHeader(204)
	})

	// ---- blueprints ----
	mux.HandleFunc("GET /blueprints", func(w http.ResponseWriter, r *http.Request) {
		bps, err := st.ListBlueprints(r.Context(), false)
		if err != nil {
			fail(w, 500, err.Error())
			return
		}
		for i := range bps {
			for j := range bps[i].Items {
				bps[i].Items[j].Payload = nil // the list stays small; GET one for the profile bodies
			}
		}
		writeJSON(w, 200, map[string]any{"blueprints": bps})
	})
	// persist checks and stores a blueprint, answering the request; save and the translator's apply both end here.
	persist := func(r *http.Request, b Blueprint, create bool) (int, any) {
		if a.ResolveApp != nil {
			for i := range b.Items {
				if it := &b.Items[i]; it.Kind == "app" && it.AdamID != "" && it.BundleID == "" {
					bundle, err := a.ResolveApp(r.Context(), it.AdamID)
					if err != nil {
						return 422, map[string]string{"error": "item " + it.ID + ": " + err.Error()}
					}
					it.BundleID = bundle
				}
			}
		}
		if err := b.Prepare(); err != nil {
			return 422, map[string]string{"error": err.Error()}
		}
		env, err := e.Env(r.Context())
		if err != nil {
			return 500, map[string]string{"error": err.Error()}
		}
		if _, err := b.Scope.Expand(env); err != nil {
			return 422, map[string]string{"error": "scope: " + err.Error()}
		}
		if create {
			if _, err := st.GetBlueprint(r.Context(), b.ID); err == nil {
				return 409, map[string]string{"error": "a blueprint with that id exists; PUT replaces it"}
			}
		}
		by, _, _ := r.BasicAuth()
		out, err := st.SaveBlueprint(r.Context(), b, by, env)
		if err != nil {
			return 500, map[string]string{"error": err.Error()}
		}
		e.Invalidate()
		code := 200
		if create {
			code = 201
		}
		return code, out
	}
	save := func(w http.ResponseWriter, r *http.Request, id string, create bool) {
		var b Blueprint
		if !decode(w, r, &b) {
			return
		}
		if id != "" {
			b.ID = id
		}
		code, body := persist(r, b, create)
		writeJSON(w, code, body)
	}
	mux.HandleFunc("POST /blueprints", func(w http.ResponseWriter, r *http.Request) { save(w, r, "", true) })
	mux.HandleFunc("PUT /blueprints/{id}", func(w http.ResponseWriter, r *http.Request) { save(w, r, r.PathValue("id"), false) })
	mux.HandleFunc("GET /blueprints/{id}", func(w http.ResponseWriter, r *http.Request) {
		b, err := st.GetBlueprint(r.Context(), r.PathValue("id"))
		if err != nil {
			storeErr(w, err)
			return
		}
		writeJSON(w, 200, b)
	})
	mux.HandleFunc("DELETE /blueprints/{id}", func(w http.ResponseWriter, r *http.Request) {
		env, _ := e.Env(r.Context())
		if err := st.DeleteBlueprint(r.Context(), r.PathValue("id"), env); err != nil {
			storeErr(w, err)
			return
		}
		e.Invalidate()
		w.WriteHeader(204)
	})
	mux.HandleFunc("GET /blueprints/{id}/revisions", func(w http.ResponseWriter, r *http.Request) {
		revs, err := st.Revisions(r.Context(), r.PathValue("id"), pageSizeOr(r.URL.Query().Get("limit"), 50))
		if err != nil {
			fail(w, 500, err.Error())
			return
		}
		type row struct {
			Revision  int    `json:"revision"`
			UpdatedAt any    `json:"updated_at"`
			UpdatedBy string `json:"updated_by,omitempty"`
			Items     int    `json:"items"`
		}
		out := make([]row, len(revs))
		for i, b := range revs {
			out[i] = row{b.Revision, b.UpdatedAt, b.UpdatedBy, len(b.Items)}
		}
		writeJSON(w, 200, map[string]any{"revisions": out})
	})
	// GET /blueprints/{id}/revisions/{n}: the whole blueprint as that revision saved it (items with their profile bodies), also for a blueprint that was deleted since.
	mux.HandleFunc("GET /blueprints/{id}/revisions/{n}", func(w http.ResponseWriter, r *http.Request) {
		n, err := strconv.Atoi(r.PathValue("n"))
		if err != nil || n < 1 {
			fail(w, 400, "the revision is a number, 1 or more")
			return
		}
		b, err := st.Revision(r.Context(), r.PathValue("id"), n)
		if err != nil {
			storeErr(w, err)
			return
		}
		writeJSON(w, 200, b)
	})
	mux.HandleFunc("POST /blueprints/{id}/rollback", func(w http.ResponseWriter, r *http.Request) {
		want, err := strconv.Atoi(r.URL.Query().Get("revision"))
		if err != nil {
			fail(w, 400, "revision=N is required")
			return
		}
		revs, err := st.Revisions(r.Context(), r.PathValue("id"), 1000)
		if err != nil {
			fail(w, 500, err.Error())
			return
		}
		for _, old := range revs {
			if old.Revision == want {
				env, _ := e.Env(r.Context())
				by, _, _ := r.BasicAuth()
				out, err := st.SaveBlueprint(r.Context(), old, by, env)
				if err != nil {
					fail(w, 500, err.Error())
					return
				}
				e.Invalidate()
				writeJSON(w, 200, out)
				return
			}
		}
		fail(w, 404, "no such revision")
	})
	// preview answers how many devices a blueprint's scope reaches, a sample of them, and how its rings would reach them. It reads only.
	preview := func(w http.ResponseWriter, r *http.Request, b *Blueprint) {
		env, err := e.Env(r.Context())
		if err != nil {
			fail(w, 500, err.Error())
			return
		}
		scope, err := b.Scope.Expand(env)
		if err != nil {
			fail(w, 422, err.Error())
			return
		}
		total, err := st.CountDevices(r.Context(), scope)
		if err != nil {
			fail(w, 500, err.Error())
			return
		}
		sample, _ := st.QueryDevices(r.Context(), scope, "", 20)
		if sample == nil {
			sample = []Device{}
		}
		// How the staged rollout would reach the devices in scope (up to the first 10,000).
		rings := map[string]int{}
		after, seen := "", 0
		for seen < 10000 {
			page, err := st.QueryDevices(r.Context(), scope, after, 1000)
			if err != nil || len(page) == 0 {
				break
			}
			for _, d := range page {
				if !d.Active {
					continue
				}
				at, ok := eligibleAt(b, d.ID)
				switch {
				case !ok:
					rings["not reached"]++
				case at.Equal(b.RolloutAt):
					rings["immediately"]++
				default:
					rings["after "+at.Sub(b.RolloutAt).String()]++
				}
			}
			seen += len(page)
			after = page[len(page)-1].ID
		}
		writeJSON(w, 200, map[string]any{"devices_in_scope": total, "sample": sample, "rollout": rings})
	}
	mux.HandleFunc("GET /blueprints/{id}/preview", func(w http.ResponseWriter, r *http.Request) {
		b, err := st.GetBlueprint(r.Context(), r.PathValue("id"))
		if err != nil {
			storeErr(w, err)
			return
		}
		preview(w, r, b)
	})
	// POST /blueprints/preview takes a draft {id?, scope, rings?, items?} that is not saved and answers like the saved preview. Nothing is written. The scope and the rings are checked
	// as a save checks them (422). id seeds the rings' device buckets, so the draft of an existing blueprint reaches the same devices the saved one does; items are accepted so the
	// whole draft can be posted, and are not evaluated (a save checks them).
	mux.HandleFunc("POST /blueprints/preview", func(w http.ResponseWriter, r *http.Request) {
		var b Blueprint
		if !decode(w, r, &b) {
			return
		}
		if err := b.Scope.Validate(); err != nil {
			fail(w, 422, "scope: "+err.Error())
			return
		}
		if err := validateRings(b.Rings); err != nil {
			fail(w, 422, err.Error())
			return
		}
		b.RolloutAt = e.Now()
		preview(w, r, &b)
	})
	// GET /blueprints/presets: the Platform SSO presets a platform_sso item can name and the parameters each takes.
	mux.HandleFunc("GET /blueprints/presets", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"presets": SSOPresetList()})
	})
	// ---- applications: what each blueprint item did on each device, paged ----
	listApps := func(w http.ResponseWriter, r *http.Request, blueprint string) {
		q := r.URL.Query()
		if st := q.Get("state"); st != "" && !ValidState(st) {
			fail(w, 422, "state is one of "+strings.Join(ApplicationStates, ", "))
			return
		}
		page, err := st.ListApplications(r.Context(), ApplicationQuery{Blueprint: blueprint, State: q.Get("state"), Q: q.Get("q"), After: q.Get("cursor"), Limit: pageSize(q.Get("limit"))})
		switch {
		case errors.Is(err, ErrBadCursor):
			fail(w, 400, err.Error())
		case err != nil:
			fail(w, 500, err.Error())
		default:
			writeJSON(w, 200, page)
		}
	}
	// GET /blueprints/{id}/applications?state=&q=&limit=&cursor=
	mux.HandleFunc("GET /blueprints/{id}/applications", func(w http.ResponseWriter, r *http.Request) {
		b, err := st.GetBlueprint(r.Context(), r.PathValue("id"))
		if err != nil {
			storeErr(w, err)
			return
		}
		listApps(w, r, b.ID)
	})
	// GET /applications?state=&blueprint=&q=&limit=&cursor=: across blueprints. The state is required, so the listing is by an index: ?state=failed is the fleet's failures.
	mux.HandleFunc("GET /applications", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("state") == "" {
			fail(w, 422, "state is required (one of "+strings.Join(ApplicationStates, ", ")+")")
			return
		}
		listApps(w, r, r.URL.Query().Get("blueprint"))
	})
	mux.HandleFunc("GET /blueprints/{id}/status", func(w http.ResponseWriter, r *http.Request) {
		b, err := st.GetBlueprint(r.Context(), r.PathValue("id"))
		if err != nil {
			storeErr(w, err)
			return
		}
		counts, err := st.Status(r.Context(), b.ID)
		if err != nil {
			fail(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"blueprint": b.ID, "revision": b.Revision, "rollout_at": b.RolloutAt, "states": counts})
	})

	// ---- devices Apple assigned to this server, known before they enroll ----
	mux.HandleFunc("GET /dep-devices", func(w http.ResponseWriter, r *http.Request) {
		n := pageSize(r.URL.Query().Get("limit"))
		rows, err := st.ListDEP(r.Context(), r.URL.Query().Get("cursor"), n+1)
		if err != nil {
			fail(w, 500, err.Error())
			return
		}
		next := ""
		if len(rows) > n {
			rows = rows[:n]
			next = rows[n-1].Serial
		}
		writeJSON(w, 200, map[string]any{"devices": rows, "next": next})
	})

	// ---- groups ----
	mux.HandleFunc("GET /groups", func(w http.ResponseWriter, r *http.Request) {
		gs, err := st.ListGroups(r.Context())
		if err != nil {
			fail(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"groups": gs})
	})
	mux.HandleFunc("PUT /groups/{id}", func(w http.ResponseWriter, r *http.Request) {
		var g Group
		if !decode(w, r, &g) {
			return
		}
		g.ID = r.PathValue("id")
		if g.Name == "" {
			g.Name = g.ID
		}
		if err := st.PutGroup(r.Context(), g); err != nil {
			fail(w, 422, err.Error())
			return
		}
		e.Invalidate()
		writeJSON(w, 200, g)
	})
	mux.HandleFunc("DELETE /groups/{id}", func(w http.ResponseWriter, r *http.Request) {
		if err := st.DeleteGroup(r.Context(), r.PathValue("id")); err != nil {
			storeErr(w, err)
			return
		}
		e.Invalidate()
		w.WriteHeader(204)
	})

	// ---- devices ----
	// GET /devices?platform=&model=&serial=&name=&dep_name=&enroll_type=&user=&tag=&group=&os_version_lt=&cursor=&limit=  (every filter given must match)
	mux.HandleFunc("GET /devices", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		var all []Rule
		for _, f := range []string{"platform", "model", "serial", "name", "dep_name", "enroll_type", "user", "tag", "group"} {
			if v := q.Get(f); v != "" {
				all = append(all, Rule{Field: f, Op: "eq", Value: v})
			}
		}
		if v := q.Get("os_version_lt"); v != "" {
			all = append(all, Rule{Field: "os_version", Op: "lt", Value: v})
		}
		rule := Rule{All: all}
		if err := rule.Validate(); err != nil {
			fail(w, 422, err.Error())
			return
		}
		env, _ := e.Env(r.Context())
		x, err := rule.Expand(env)
		if err != nil {
			fail(w, 422, err.Error())
			return
		}
		n := pageSize(q.Get("limit"))
		ds, err := st.QueryDevices(r.Context(), x, q.Get("cursor"), n+1)
		if err != nil {
			fail(w, 500, err.Error())
			return
		}
		next := ""
		if len(ds) > n {
			ds = ds[:n]
			next = ds[n-1].ID
		}
		writeJSON(w, 200, map[string]any{"devices": a.views(r.Context(), ds), "next": next})
	})
	mux.HandleFunc("POST /devices/query", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Rule  Rule   `json:"rule"`
			After string `json:"after"`
			Limit int    `json:"limit"`
		}
		if !decode(w, r, &req) {
			return
		}
		if err := req.Rule.Validate(); err != nil {
			fail(w, 422, err.Error())
			return
		}
		env, _ := e.Env(r.Context())
		x, err := req.Rule.Expand(env)
		if err != nil {
			fail(w, 422, err.Error())
			return
		}
		n := pageSize(strconv.Itoa(req.Limit))
		ds, err := st.QueryDevices(r.Context(), x, req.After, n+1)
		if err != nil {
			fail(w, 500, err.Error())
			return
		}
		next := ""
		if len(ds) > n {
			ds = ds[:n]
			next = ds[n-1].ID
		}
		writeJSON(w, 200, map[string]any{"devices": a.views(r.Context(), ds), "next": next})
	})
	mux.HandleFunc("GET /devices/{id}", func(w http.ResponseWriter, r *http.Request) {
		d, err := st.GetDevice(r.Context(), r.PathValue("id"))
		if err != nil {
			storeErr(w, err)
			return
		}
		apps, _ := st.Applications(r.Context(), d.ID)
		out := map[string]any{"device": a.views(r.Context(), []Device{*d})[0], "applications": apps}
		if e.Releases != nil {
			if s, ok := e.Releases.Compare(d.Platform, d.OSVersion); ok {
				out["os_status"] = s
			}
		}
		writeJSON(w, 200, out)
	})
	setList := func(field string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			var body struct {
				Values []string `json:"values"`
			}
			if !decode(w, r, &body) {
				return
			}
			sort.Strings(body.Values)
			if err := st.SetDeviceFields(r.Context(), r.PathValue("id"), bson.D{{Key: field, Value: body.Values}}, true); err != nil {
				storeErr(w, err)
				return
			}
			w.WriteHeader(204)
		}
	}
	mux.HandleFunc("PUT /devices/{id}/tags", setList("tags"))
	mux.HandleFunc("PUT /devices/{id}/groups", setList("groups"))

	// ---- platform applicability ----
	mux.HandleFunc("GET /applicability", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"overrides": a.Applicability.List()})
	})
	mux.HandleFunc("PUT /applicability/{id}", func(w http.ResponseWriter, r *http.Request) {
		var o applicability.Override
		if !decode(w, r, &o) {
			return
		}
		o.ID = r.PathValue("id")
		if err := a.Applicability.Put(r.Context(), o); err != nil {
			fail(w, 422, err.Error())
			return
		}
		e.Store.Touch(r.Context(), Rule{}) // every device is looked at again with the new rule
		writeJSON(w, 200, o)
	})
	mux.HandleFunc("DELETE /applicability/{id}", func(w http.ResponseWriter, r *http.Request) {
		if err := a.Applicability.Delete(r.Context(), r.PathValue("id")); err != nil {
			fail(w, 500, err.Error())
			return
		}
		e.Store.Touch(r.Context(), Rule{})
		w.WriteHeader(204)
	})
	// Try a profile against a platform without saving anything.
	mux.HandleFunc("POST /applicability/check", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Profile   []byte `json:"profile"`
			Platform  string `json:"platform"`
			OSVersion string `json:"os_version"`
		}
		if !decode(w, r, &req) {
			return
		}
		res, err := a.Applicability.Apply(req.Profile, req.Platform, req.OSVersion)
		if err != nil {
			fail(w, 422, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"not_applicable": res.NotApplicable, "left_out": res.LeftOut, "profile": res.Profile})
	})

	// ---- Apple schemas ----
	mux.HandleFunc("GET /schemas", func(w http.ResponseWriter, r *http.Request) {
		s := schemas.Current()
		writeJSON(w, 200, map[string]any{"ref": s.Ref, "fetched_at": s.FetchedAt, "commands": len(s.Commands), "profile_payloads": len(s.Profiles)})
	})
	mux.HandleFunc("POST /schemas/refresh", func(w http.ResponseWriter, r *http.Request) {
		if a.SchemaRefresher == nil {
			fail(w, 501, "schema refresh is not configured")
			return
		}
		s, changed, err := a.SchemaRefresher.Check(r.Context())
		if err != nil {
			fail(w, 502, err.Error())
			return
		}
		e.Store.Touch(r.Context(), Rule{})
		writeJSON(w, 200, map[string]any{"changed": changed, "ref": s.Ref, "commands": len(s.Commands), "profile_payloads": len(s.Profiles)})
	})
	mux.HandleFunc("GET /schemas/profiles", func(w http.ResponseWriter, r *http.Request) {
		type row struct {
			PayloadType string                    `json:"payload_type"`
			Title       string                    `json:"title"`
			OS          map[string]schemas.OSInfo `json:"os,omitempty"`
		}
		var rows []row
		for _, p := range schemas.Current().Profiles {
			rows = append(rows, row{p.PayloadType, p.Title, p.OS})
		}
		writeJSON(w, 200, map[string]any{"profiles": rows})
	})
	mux.HandleFunc("GET /schemas/profiles/{type}", func(w http.ResponseWriter, r *http.Request) {
		p, ok := schemas.Current().Profile(r.PathValue("type"))
		if !ok {
			fail(w, 404, "no such payload type")
			return
		}
		writeJSON(w, 200, p)
	})

	// ---- declarative device management ----
	// How far the fleet is on declarative management, and what is left on profiles: where a native declaration exists and where Apple has deprecated a profile payload.
	mux.HandleFunc("GET /ddm/coverage", func(w http.ResponseWriter, r *http.Request) {
		bps, err := st.ListBlueprints(r.Context(), false)
		if err != nil {
			fail(w, 500, err.Error())
			return
		}
		equiv := ddm.Equivalents()
		set := schemas.Current()
		type payloadRow struct {
			Type         string            `json:"type"`
			NativeTypes  []string          `json:"native_declarations,omitempty"`
			DeprecatedIn map[string]string `json:"deprecated_in,omitempty"`
			RemovedIn    map[string]string `json:"removed_in,omitempty"`
		}
		type itemRow struct {
			Blueprint string       `json:"blueprint"`
			Item      string       `json:"item"`
			Kind      string       `json:"kind"`
			Delivery  string       `json:"delivery,omitempty"`
			Payloads  []payloadRow `json:"payloads,omitempty"`
		}
		var items []itemRow
		for _, b := range bps {
			for _, it := range b.Items {
				row := itemRow{Blueprint: b.ID, Item: it.ID, Kind: it.Kind, Delivery: it.Delivery}
				if it.Kind == "profile" {
					for _, typ := range profilePayloadTypes(it.Payload) {
						pr := payloadRow{Type: typ, NativeTypes: equiv[typ]}
						if def, ok := set.Profile(typ); ok {
							for os, info := range def.OS {
								if info.Deprecated != "" && info.Deprecated != "n/a" {
									if pr.DeprecatedIn == nil {
										pr.DeprecatedIn = map[string]string{}
									}
									pr.DeprecatedIn[os] = info.Deprecated
								}
								if info.Removed != "" && info.Removed != "n/a" {
									if pr.RemovedIn == nil {
										pr.RemovedIn = map[string]string{}
									}
									pr.RemovedIn[os] = info.Removed
								}
							}
						}
						row.Payloads = append(row.Payloads, pr)
					}
				}
				items = append(items, row)
			}
		}
		counts, err := st.DeliveryCounts(r.Context())
		if err != nil {
			fail(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"items": items, "applications_by_delivery": counts, "profile_payloads_with_native_declarations": len(equiv)})
	})
	// Express a profile as native declarations where Apple has an equivalent. Nothing is saved; the result says what could not be translated.
	mux.HandleFunc("POST /ddm/translate", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Profile     []byte `json:"profile"`
			Declaration string `json:"declaration"`
			// Blueprint names an existing blueprint to add the translated items to; nothing is saved unless Apply is true, and the items are returned either way.
			Blueprint string `json:"blueprint"`
			Apply     bool   `json:"apply"`
			IDPrefix  string `json:"id_prefix"`
		}
		if !decode(w, r, &req) {
			return
		}
		var p struct {
			PayloadContent []map[string]any
		}
		if err := plist.Unmarshal(req.Profile, &p); err != nil {
			fail(w, 422, "the profile is not a valid property list: "+err.Error())
			return
		}
		type outRow struct {
			PayloadType string `json:"payload_type"`
			*ddm.Translation
			Note string `json:"note,omitempty"`
		}
		var out []outRow
		var rows []TranslationRow
		for _, c := range p.PayloadContent {
			typ, _ := c["PayloadType"].(string)
			display, _ := c["PayloadDisplayName"].(string)
			var trs []*ddm.Translation
			var ok bool
			if req.Declaration != "" {
				var tr *ddm.Translation
				if tr, ok = ddm.Translate(typ, c, req.Declaration, schemas.Current()); ok {
					trs = []*ddm.Translation{tr}
				}
			} else {
				trs, ok = ddm.TranslateAll(typ, c, schemas.Current())
			}
			if !ok {
				out = append(out, outRow{PayloadType: typ, Note: "no native declaration for this payload type: keep it as a profile (it is delivered as a legacy-profile declaration where the device allows)"})
				continue
			}
			for _, tr := range trs {
				out = append(out, outRow{PayloadType: typ, Translation: tr})
				rows = append(rows, TranslationRow{Name: display, PayloadType: typ, Translation: tr})
			}
		}
		items, err := TranslationItems(rows, req.IDPrefix)
		if err != nil {
			fail(w, 422, err.Error())
			return
		}
		resp := map[string]any{"payloads": out, "items": items}
		if req.Apply {
			if req.Blueprint == "" {
				fail(w, 400, "apply needs the blueprint to add the items to")
				return
			}
			b, err := st.GetBlueprint(r.Context(), req.Blueprint)
			if err != nil {
				fail(w, 404, "no such blueprint")
				return
			}
			mergeItems(b, items)
			code, body := persist(r, *b, false)
			if code >= 300 {
				writeJSON(w, code, body)
				return
			}
			resp["saved"] = body
		}
		writeJSON(w, 200, resp)
	})
	// How much of each profile payload the translator covers, by the pinned schemas and the alias table: what to look at after a schema update.
	mux.HandleFunc("GET /ddm/translate/coverage", func(w http.ResponseWriter, r *http.Request) {
		set := schemas.Current()
		writeJSON(w, 200, map[string]any{"schema": set.Ref, "payloads": ddm.Coverage(set)})
	})
	// From which OS version declarative management, and its software update features, are available, per platform; and every declaration type for one platform.
	mux.HandleFunc("GET /ddm/support", func(w http.ResponseWriter, r *http.Request) {
		set := schemas.Current()
		if p := r.URL.Query().Get("platform"); p != "" {
			writeJSON(w, 200, map[string]any{"platform": p, "schema": set.Ref, "declarations": ddm.SupportFor(set, p)})
			return
		}
		writeJSON(w, 200, map[string]any{"schema": set.Ref, "platforms": ddm.Support(set)})
	})
	mux.HandleFunc("GET /ddm/devices/{id}", func(w http.ResponseWriter, r *http.Request) {
		if e.DDM == nil {
			fail(w, 501, "declarative management is not enabled")
			return
		}
		id := r.PathValue("id")
		decls, err := e.DDM.List(r.Context(), id)
		if err != nil {
			fail(w, 500, err.Error())
			return
		}
		state, _ := e.DDM.State(r.Context(), id)
		status, items, at, _ := e.DDM.Status(r.Context(), id)
		type row struct {
			Identifier string `json:"identifier"`
			Kind       string `json:"kind"`
			Type       string `json:"type"`
			Token      string `json:"server_token"`
			Source     string `json:"source"`
			Payload    any    `json:"payload,omitempty"`
		}
		rows := make([]row, len(decls))
		for i, d := range decls {
			rows[i] = row{d.Identifier, d.Kind, d.Type, d.Token(), d.Source, d.Payload}
		}
		writeJSON(w, 200, map[string]any{"declarations": rows, "sync": state, "status": status, "status_items": items, "status_at": at})
	})

	// ---- Apple OS releases ----
	mux.HandleFunc("GET /os-releases", func(w http.ResponseWriter, r *http.Request) {
		all := e.Releases.All()
		if p := r.URL.Query().Get("platform"); p != "" {
			f := all[:0:0]
			for _, x := range all {
				if x.Platform == p {
					f = append(f, x)
				}
			}
			all = f
		}
		writeJSON(w, 200, map[string]any{"releases": all, "updated_at": e.Releases.UpdatedAt()})
	})
	mux.HandleFunc("GET /os-releases/latest", func(w http.ResponseWriter, r *http.Request) {
		out := map[string]any{}
		for _, p := range releasePlatforms {
			if rel, ok := e.Releases.Latest(p); ok {
				byMajor := map[string]string{}
				for _, m := range e.Releases.Majors(p) {
					if x, ok := e.Releases.LatestInMajor(p, m); ok {
						byMajor[strconv.Itoa(m)] = x.Version
					}
				}
				out[p] = map[string]any{"latest": rel, "by_major": byMajor}
			}
		}
		writeJSON(w, 200, out)
	})
	mux.HandleFunc("POST /os-releases/refresh", func(w http.ResponseWriter, r *http.Request) {
		if a.OSReleases == nil {
			fail(w, 501, "the releases feed is not configured")
			return
		}
		n, err := a.OSReleases.Check(r.Context())
		if err != nil {
			fail(w, 502, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"new_releases": n})
	})
	return mux
}

var _ = context.Background

// profilePayloadTypes lists the payload types inside a configuration profile.
func profilePayloadTypes(profile []byte) []string {
	var p struct {
		PayloadContent []struct{ PayloadType string }
	}
	if plist.Unmarshal(profile, &p) != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, c := range p.PayloadContent {
		if c.PayloadType != "" && !seen[c.PayloadType] {
			seen[c.PayloadType] = true
			out = append(out, c.PayloadType)
		}
	}
	return out
}
