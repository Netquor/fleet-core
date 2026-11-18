package blueprints

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// apiClient serves the blueprint API over the fixture's engine.
func (f *fixture) apiClient(t *testing.T) func(method, path, body string) (int, string) {
	srv := httptest.NewServer((&API{Engine: f.eng}).Handler())
	t.Cleanup(srv.Close)
	return func(method, path, body string) (int, string) {
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}
}

func passcodeBlueprint(id string, length int) string {
	return fmt.Sprintf(`{"id":%q,"name":"Passcode","enabled":true,"scope":{"field":"platform","op":"eq","value":"macOS"},
	 "items":[{"id":"pw","kind":"declaration","declaration_type":"com.apple.configuration.passcode.settings","declaration":{"RequirePasscode":true,"MinimumLength":%d}}]}`, id, length)
}

// A past revision is read whole, from the history, with every item's content; the listing names the revisions.
func TestReadOneRevision(t *testing.T) {
	for _, sealed := range []bool{false, true} {
		t.Run(fmt.Sprintf("sealed=%v", sealed), func(t *testing.T) {
			f := newFixture(t)
			if sealed {
				f.store.Sealer = ringOf(t, 7).For(testTenant)
			}
			api := f.apiClient(t)
			if code, b := api("POST", "/blueprints", passcodeBlueprint("pc", 6)); code != 201 {
				t.Fatalf("create: %d %s", code, b)
			}
			if code, b := api("PUT", "/blueprints/pc", passcodeBlueprint("pc", 12)); code != 200 {
				t.Fatalf("update: %d %s", code, b)
			}
			read := func(n string) (int, Blueprint) {
				code, b := api("GET", "/blueprints/pc/revisions/"+n, "")
				var bp Blueprint
				_ = json.Unmarshal([]byte(b), &bp)
				return code, bp
			}
			code, one := read("1")
			if code != 200 || one.Revision != 1 || one.ID != "pc" || len(one.Items) != 1 || one.Items[0].Declaration["MinimumLength"] != float64(6) || one.Items[0].Declaration["RequirePasscode"] != true {
				t.Errorf("revision 1: %d %+v", code, one)
			}
			code, two := read("2")
			if code != 200 || two.Revision != 2 || two.Items[0].Declaration["MinimumLength"] != float64(12) {
				t.Errorf("revision 2: %d %+v", code, two)
			}
			if code, _ := read("3"); code != 404 {
				t.Errorf("a revision that does not exist: %d", code)
			}
			for _, bad := range []string{"0", "-1", "x"} {
				if code, _ := read(bad); code != 400 {
					t.Errorf("revision %q: %d, want 400", bad, code)
				}
			}
			if code, _ := api("GET", "/blueprints/nope/revisions/1", ""); code != 404 {
				t.Errorf("a blueprint that does not exist: %d", code)
			}
			// the document is plain JSON, not the driver's ordered documents
			_, raw := api("GET", "/blueprints/pc/revisions/1", "")
			if !strings.Contains(raw, `"declaration":{"MinimumLength":6,"RequirePasscode":true}`) {
				t.Errorf("the declaration is not plain JSON: %s", raw)
			}
			// the history outlives the blueprint
			if code, _ := api("DELETE", "/blueprints/pc", ""); code != 204 {
				t.Fatal("delete")
			}
			if code, one := read("1"); code != 200 || one.Revision != 1 {
				t.Errorf("revision 1 of a deleted blueprint: %d %+v", code, one)
			}
			// the listing, and its limit
			_, list := api("GET", "/blueprints/pc/revisions", "")
			var revs struct {
				Revisions []struct{ Revision int } `json:"revisions"`
			}
			_ = json.Unmarshal([]byte(list), &revs)
			if len(revs.Revisions) != 2 || revs.Revisions[0].Revision != 2 {
				t.Errorf("listing: %s", list)
			}
			_, list = api("GET", "/blueprints/pc/revisions?limit=1", "")
			_ = json.Unmarshal([]byte(list), &revs)
			if len(revs.Revisions) != 1 || revs.Revisions[0].Revision != 2 {
				t.Errorf("listing with limit 1: %s", list)
			}
		})
	}
}

// A draft is previewed like a saved blueprint, without being saved.
func TestPreviewDraft(t *testing.T) {
	f := newFixture(t)
	api := f.apiClient(t)
	for i := 0; i < 12; i++ {
		f.device(fmt.Sprintf("mac-%02d", i), "macOS", "15.0")
	}
	f.device("phone", "iOS", "18.0")
	draft := `{"id":"staged","scope":{"field":"platform","op":"eq","value":"macOS"},"rings":[{"name":"pilot","percent":25,"after_seconds":0},{"name":"all","percent":100,"after_seconds":3600}],
	 "items":[{"id":"pw","kind":"declaration"}]}`
	code, body := api("POST", "/blueprints/preview", draft)
	if code != 200 {
		t.Fatalf("preview: %d %s", code, body)
	}
	type shape struct {
		InScope int64            `json:"devices_in_scope"`
		Sample  []map[string]any `json:"sample"`
		Rollout map[string]int   `json:"rollout"`
	}
	var got shape
	_ = json.Unmarshal([]byte(body), &got)
	total := 0
	for _, n := range got.Rollout {
		total += n
	}
	if got.InScope != 12 || len(got.Sample) != 12 || total != 12 || got.Rollout["immediately"] == 0 || got.Rollout["after 1h0m0s"] == 0 {
		t.Errorf("draft preview: %s", body)
	}
	// nothing was written
	if code, _ := api("GET", "/blueprints/staged", ""); code != 404 {
		t.Errorf("the draft was saved: %d", code)
	}
	if revs, _ := f.store.Revisions(f.ctx, "staged", 10); len(revs) != 0 {
		t.Errorf("the draft left %d revisions", len(revs))
	}
	if list, _ := f.store.ListBlueprints(f.ctx, false); len(list) != 0 {
		t.Errorf("the draft left %d blueprints", len(list))
	}
	// saved, the same blueprint is previewed the same way
	saved := `{"id":"staged","enabled":true,"scope":{"field":"platform","op":"eq","value":"macOS"},"rings":[{"name":"pilot","percent":25,"after_seconds":0},{"name":"all","percent":100,"after_seconds":3600}],"items":[]}`
	if code, b := api("POST", "/blueprints", saved); code != 201 {
		t.Fatalf("save: %d %s", code, b)
	}
	_, sb := api("GET", "/blueprints/staged/preview", "")
	var want shape
	_ = json.Unmarshal([]byte(sb), &want)
	if want.InScope != got.InScope || fmt.Sprint(want.Rollout) != fmt.Sprint(got.Rollout) {
		t.Errorf("saved preview %s differs from the draft's %s", sb, body)
	}
	// no rings: everyone at once, and an empty scope answer is an empty list, not null
	_, b := api("POST", "/blueprints/preview", `{"scope":{"field":"platform","op":"eq","value":"tvOS"}}`)
	if !strings.Contains(b, `"devices_in_scope":0`) || !strings.Contains(b, `"sample":[]`) {
		t.Errorf("empty scope: %s", b)
	}
	_, b = api("POST", "/blueprints/preview", `{"scope":{"field":"platform","op":"eq","value":"iOS"}}`)
	if !strings.Contains(b, `"immediately":1`) {
		t.Errorf("no rings: %s", b)
	}
	// bad drafts
	for name, bad := range map[string]string{
		"scope field": `{"scope":{"field":"nonsense","op":"eq","value":"x"}}`,
		"scope op":    `{"scope":{"field":"platform","op":"wat","value":"x"}}`,
		"ring range":  `{"scope":{},"rings":[{"percent":0,"after_seconds":0}]}`,
		"ring twice":  `{"scope":{},"rings":[{"percent":50,"after_seconds":0},{"percent":50,"after_seconds":9}]}`,
		"ring delay":  `{"scope":{},"rings":[{"percent":50,"after_seconds":-1}]}`,
	} {
		if code, b := api("POST", "/blueprints/preview", bad); code != 422 {
			t.Errorf("%s: %d %s, want 422", name, code, b)
		}
	}
	if code, _ := api("POST", "/blueprints/preview", `{`); code != 400 {
		t.Errorf("not JSON: %d", code)
	}
}

func putApp(t *testing.T, f *fixture, device, blueprint, item, state, errText string) {
	t.Helper()
	if err := f.store.PutApplication(f.ctx, Application{Device: device, Blueprint: blueprint, Item: item, Kind: "profile", Identifier: "com.example." + item, Hash: "h", State: state, Error: errText}); err != nil {
		t.Fatal(err)
	}
}

type appList struct {
	Applications []ApplicationRow `json:"applications"`
	Next         string           `json:"next"`
}

// Applications are listed a page at a time, for one blueprint and across the fleet, with their devices' names.
func TestListApplications(t *testing.T) {
	f := newFixture(t)
	api := f.apiClient(t)
	for i := 1; i <= 5; i++ {
		id := fmt.Sprintf("dev-%d", i)
		f.device(id, "macOS", "15.0")
		if err := f.store.SetDeviceFields(f.ctx, id, bson.D{{Key: "name", Value: fmt.Sprintf("kim-mbp-%d", i)}}, false); err != nil {
			t.Fatal(err)
		}
	}
	f.save(Blueprint{ID: "alpha", Enabled: true})
	f.save(Blueprint{ID: "beta", Enabled: true})
	for i := 1; i <= 5; i++ {
		d := fmt.Sprintf("dev-%d", i)
		putApp(t, f, d, "alpha", "wifi", StateApplied, "")
		putApp(t, f, d, "alpha", "vpn", map[bool]string{true: StateFailed, false: StatePending}[i%2 == 1], map[bool]string{true: "payload rejected", false: ""}[i%2 == 1])
	}
	putApp(t, f, "dev-2", "beta", "cert", StateFailed, "certificate expired")
	putApp(t, f, "dev-4", "beta", "cert", StateApplied, "")

	list := func(path string) (int, appList) {
		code, b := api("GET", path, "")
		var l appList
		_ = json.Unmarshal([]byte(b), &l)
		return code, l
	}
	keys := func(l appList) []string {
		var out []string
		for _, a := range l.Applications {
			out = append(out, a.Blueprint+"/"+a.Device+"/"+a.Item)
		}
		return out
	}

	// all of one blueprint, in pages of 3: every row once, in order, with the device's name
	var seen []string
	path := "/blueprints/alpha/applications?limit=3"
	for pages := 0; ; pages++ {
		code, l := list(path)
		if code != 200 || pages > 5 {
			t.Fatalf("page %d: %d", pages, code)
		}
		if len(l.Applications) > 3 {
			t.Fatalf("a page of %d", len(l.Applications))
		}
		seen = append(seen, keys(l)...)
		if l.Next == "" {
			break
		}
		path = "/blueprints/alpha/applications?limit=3&cursor=" + l.Next
	}
	if len(seen) != 10 || !sort.StringsAreSorted(seen) {
		t.Errorf("paged rows: %v", seen)
	}
	for i, k := range seen {
		if i > 0 && k == seen[i-1] {
			t.Errorf("repeated row %s", k)
		}
	}
	_, one := list("/blueprints/alpha/applications?limit=1")
	if len(one.Applications) != 1 || one.Applications[0].DeviceName != "kim-mbp-1" || one.Applications[0].Serial != "Sdev-1" || one.Applications[0].Identifier != "com.example.vpn" || one.Next == "" {
		t.Errorf("first row: %+v next %q", one.Applications, one.Next)
	}

	// by state
	_, failed := list("/blueprints/alpha/applications?state=failed")
	if got := keys(failed); fmt.Sprint(got) != "[alpha/dev-1/vpn alpha/dev-3/vpn alpha/dev-5/vpn]" {
		t.Errorf("alpha failed: %v", got)
	}
	if failed.Next != "" || failed.Applications[0].Error != "payload rejected" {
		t.Errorf("failed rows: %+v", failed)
	}
	// by text: the item, the error, the device
	for q, want := range map[string]string{"cert": "[]", "VPN": "[alpha/dev-1/vpn alpha/dev-2/vpn alpha/dev-3/vpn alpha/dev-4/vpn alpha/dev-5/vpn]", "rejected": "[alpha/dev-1/vpn alpha/dev-3/vpn alpha/dev-5/vpn]", "dev-4": "[alpha/dev-4/vpn alpha/dev-4/wifi]", "com.example.wifi": "[alpha/dev-1/wifi alpha/dev-2/wifi alpha/dev-3/wifi alpha/dev-4/wifi alpha/dev-5/wifi]"} {
		if _, l := list("/blueprints/alpha/applications?q=" + q); fmt.Sprint(keys(l)) != want {
			t.Errorf("q=%s: %v, want %s", q, keys(l), want)
		}
	}
	// text is literal: a regular expression character matches itself
	if _, l := list("/blueprints/alpha/applications?q=.*"); len(l.Applications) != 0 {
		t.Errorf("q=.* matched %d rows", len(l.Applications))
	}
	// state and text together, paged
	_, both := list("/blueprints/alpha/applications?state=failed&q=dev-&limit=2")
	if len(both.Applications) != 2 || both.Next == "" {
		t.Errorf("state and q: %v next %q", keys(both), both.Next)
	}

	// the fleet's failures
	code, all := list("/applications?state=failed")
	if code != 200 || fmt.Sprint(keys(all)) != "[alpha/dev-1/vpn alpha/dev-3/vpn alpha/dev-5/vpn beta/dev-2/cert]" {
		t.Errorf("fleet failures: %d %v", code, keys(all))
	}
	if all.Applications[3].DeviceName != "kim-mbp-2" || all.Applications[3].Error != "certificate expired" {
		t.Errorf("fleet failure row: %+v", all.Applications[3])
	}
	_, p1 := list("/applications?state=failed&limit=3")
	_, p2 := list("/applications?state=failed&limit=3&cursor=" + p1.Next)
	if len(p1.Applications) != 3 || p1.Next == "" || fmt.Sprint(keys(p2)) != "[beta/dev-2/cert]" || p2.Next != "" {
		t.Errorf("paged across blueprints: %v then %v", keys(p1), keys(p2))
	}
	if _, l := list("/applications?state=failed&blueprint=beta"); fmt.Sprint(keys(l)) != "[beta/dev-2/cert]" {
		t.Errorf("failures of beta: %v", keys(l))
	}
	if _, l := list("/applications?state=failed&q=expired"); fmt.Sprint(keys(l)) != "[beta/dev-2/cert]" {
		t.Errorf("failures matching text: %v", keys(l))
	}
	if code, l := list("/applications?state=licensing"); code != 200 || l.Applications == nil || len(l.Applications) != 0 {
		t.Errorf("an empty state: %d %+v", code, l)
	}

	// refused
	for path, want := range map[string]int{
		"/applications":                                400, // no state
		"/applications?state=broken":                   422,
		"/blueprints/alpha/applications?state=broken":  422,
		"/blueprints/alpha/applications?cursor=%21%21": 400,
		"/blueprints/nope/applications":                404,
	} {
		wantCode := want
		if path == "/applications" {
			wantCode = 422
		}
		if code, _ := list(path); code != wantCode {
			t.Errorf("%s: %d, want %d", path, code, wantCode)
		}
	}
}

// The listings are answered by an index in index order: no collection scan, no in-memory sort.
func TestApplicationListingsUseIndexes(t *testing.T) {
	f := newFixture(t)
	f.save(Blueprint{ID: "alpha", Enabled: true})
	putApp(t, f, "d1", "alpha", "wifi", StateFailed, "x")
	// a client of its own: the tenant check reads the fixture's commands, and an explain is not one of the store's queries
	mc, err := mongo.Connect(options.Client().ApplyURI(os.Getenv("MONGO_TEST_URI")))
	if err != nil {
		t.Fatal(err)
	}
	defer mc.Disconnect(f.ctx)
	db := mc.Database("fleetcore_bp_test")
	sortBy := bson.D{{Key: "blueprint", Value: 1}, {Key: "device", Value: 1}, {Key: "item", Value: 1}}
	for name, filter := range map[string]bson.D{
		"one blueprint":           f.store.scope(bson.D{{Key: "blueprint", Value: "alpha"}}),
		"one blueprint and state": f.store.scope(bson.D{{Key: "blueprint", Value: "alpha"}, {Key: "state", Value: "failed"}}),
		"a state":                 f.store.scope(bson.D{{Key: "state", Value: "failed"}}),
		"a state and blueprint":   f.store.scope(bson.D{{Key: "state", Value: "failed"}, {Key: "blueprint", Value: "alpha"}}),
	} {
		var out bson.M
		err := db.RunCommand(f.ctx, bson.D{{Key: "explain", Value: bson.D{{Key: "find", Value: cApplied}, {Key: "filter", Value: filter}, {Key: "sort", Value: sortBy}}}, {Key: "verbosity", Value: "queryPlanner"}}).Decode(&out)
		if err != nil {
			t.Fatal(err)
		}
		all, _ := json.Marshal(out["queryPlanner"])
		var planner struct {
			WinningPlan json.RawMessage `json:"winningPlan"`
		}
		_ = json.Unmarshal(all, &planner)
		plan := planner.WinningPlan
		if !strings.Contains(string(plan), `"IXSCAN"`) || strings.Contains(string(plan), `"COLLSCAN"`) || strings.Contains(string(plan), `"SORT"`) {
			t.Errorf("%s: %s", name, plan)
		}
	}
	// without a blueprint or a state there is no index to answer from: the store refuses
	if _, err := f.store.ListApplications(f.ctx, ApplicationQuery{}); err == nil {
		t.Error("an unbounded listing was accepted")
	}
	if _, err := f.store.ListApplications(f.ctx, ApplicationQuery{State: "failed", After: "!!"}); !errors.Is(err, ErrBadCursor) {
		t.Errorf("a bad cursor: %v", err)
	}
}

// A declaration without its declaration object is refused on write, not stored empty.
func TestDeclarationNeedsItsObject(t *testing.T) {
	f := newFixture(t)
	api := f.apiClient(t)
	for name, item := range map[string]string{
		"absent": `{"id":"pw","kind":"declaration","declaration_type":"com.apple.configuration.passcode.settings"}`,
		"null":   `{"id":"pw","kind":"declaration","declaration_type":"com.apple.configuration.passcode.settings","declaration":null}`,
		"empty":  `{"id":"pw","kind":"declaration","declaration_type":"com.apple.configuration.passcode.settings","declaration":{}}`,
	} {
		body := `{"id":"half","scope":{},"items":[` + item + `]}`
		for _, m := range []struct{ method, path string }{{"POST", "/blueprints"}, {"PUT", "/blueprints/half"}} {
			code, b := api(m.method, m.path, body)
			if code != 422 || !strings.Contains(b, "item pw") || !strings.Contains(b, "declaration object") {
				t.Errorf("%s %s %s: %d %s", name, m.method, m.path, code, b)
			}
		}
		if _, err := f.store.GetBlueprint(f.ctx, "half"); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: the blueprint was stored: %v", name, err)
		}
		if revs, _ := f.store.Revisions(f.ctx, "half", 10); len(revs) != 0 {
			t.Errorf("%s: %d revisions were stored", name, len(revs))
		}
	}
	// with its object it is saved
	if code, b := api("POST", "/blueprints", passcodeBlueprint("whole", 8)); code != 201 {
		t.Errorf("a whole declaration: %d %s", code, b)
	}
}

// Two route names are not blueprint ids.
func TestRouteNamesAreNotBlueprintIds(t *testing.T) {
	f := newFixture(t)
	api := f.apiClient(t)
	for _, id := range []string{"presets", "preview"} {
		if code, b := api("POST", "/blueprints", fmt.Sprintf(`{"id":%q,"scope":{},"items":[]}`, id)); code != 422 || !strings.Contains(b, "route") {
			t.Errorf("id %s: %d %s", id, code, b)
		}
	}
}

// The presets are listed with the parameters each needs, and what is listed is what the presets really use.
func TestPresetList(t *testing.T) {
	f := newFixture(t)
	api := f.apiClient(t)
	code, b := api("GET", "/blueprints/presets", "")
	if code != 200 {
		t.Fatalf("%d %s", code, b)
	}
	var got struct {
		Presets []struct {
			Name, Title, Note string
			Parameters        struct {
				Type       string
				Properties map[string]struct {
					Type string
				}
				Required []string
			}
		}
	}
	if err := json.Unmarshal([]byte(b), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Presets) != len(SSOPresets()) || len(got.Presets) < 3 {
		t.Fatalf("presets: %s", b)
	}
	names := []string{}
	byName := map[string]int{}
	for i, p := range got.Presets {
		names = append(names, p.Name)
		byName[p.Name] = i
		if p.Title == "" || p.Parameters.Type != "object" {
			t.Errorf("preset %s: %+v", p.Name, p)
		}
		// the schema names exactly the {{placeholders}} of the preset's payload
		raw, _ := json.Marshal(SSOPresets()[p.Name].Payload)
		want := map[string]bool{}
		for _, m := range regexp.MustCompile(`\{\{\s*([a-zA-Z0-9_]+)\s*\}\}`).FindAllStringSubmatch(string(raw), -1) {
			want[m[1]] = true
		}
		if len(want) != len(p.Parameters.Required) || len(want) != len(p.Parameters.Properties) {
			t.Errorf("preset %s: schema %+v, payload uses %v", p.Name, p.Parameters, want)
		}
		for _, r := range p.Parameters.Required {
			if !want[r] || p.Parameters.Properties[r].Type != "string" {
				t.Errorf("preset %s: parameter %s", p.Name, r)
			}
		}
	}
	if !sort.StringsAreSorted(names) {
		t.Errorf("not sorted: %v", names)
	}
	okta := got.Presets[byName["okta"]]
	if len(okta.Parameters.Required) != 1 || okta.Parameters.Required[0] != "domain" {
		t.Errorf("okta: %+v", okta)
	}
	if e := got.Presets[byName["entra"]]; len(e.Parameters.Required) != 0 {
		t.Errorf("entra needs nothing: %+v", e)
	}
}
