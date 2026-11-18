package ddm

import (
	"encoding/json"
	"testing"
)

// A device nests the status items it reports by the parts of their names. Read as dotted names, the report gives the OS version, the model and the declarations' state: with the
// nesting left as it came, none of them was found and no declaration ever left "pending".
func TestReportNestedStatusItems(t *testing.T) {
	const wire = `{"StatusItems":{
	  "device":{"operating-system":{"version":"15.0","build-version":"24A335"},"model":{"identifier":"Mac15,6"},"identifier":{"serial-number":"C02TEST"}},
	  "management":{"declarations":{
	    "activations":[{"identifier":"fc.a.act","server-token":"t1","active":true,"valid":"valid"}],
	    "configurations":[{"identifier":"fc.a","server-token":"t2","active":true,"valid":"valid"},{"identifier":"fc.b","server-token":"t3","active":false,"valid":"invalid","reasons":[{"code":"Error.ConfigurationCannotBeApplied","description":"no"}]}]}}},
	  "Errors":[],"FullReport":true}`
	var rep Report
	if err := json.Unmarshal([]byte(wire), &rep); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"device.operating-system.version": "15.0", "device.operating-system.build-version": "24A335", "device.model.identifier": "Mac15,6", "device.identifier.serial-number": "C02TEST"} {
		if got := rep.String(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	ds := rep.Declarations()
	if len(ds) != 3 {
		t.Fatalf("declarations: %+v", ds)
	}
	byID := map[string]DeclarationStatus{}
	for _, d := range ds {
		byID[d.Identifier] = d
	}
	if d := byID["fc.a"]; !d.Active || d.Valid != "valid" || d.ServerToken != "t2" {
		t.Errorf("fc.a = %+v", d)
	}
	if d := byID["fc.b"]; d.Valid != "invalid" || len(d.Reasons) != 1 {
		t.Errorf("fc.b = %+v", d)
	}
	if !rep.FullReport {
		t.Error("FullReport lost")
	}
	if _, whole := rep.StatusItems["management.declarations"]; !whole {
		t.Error("management.declarations must stay one item")
	}
}

// Reports that already use dotted names keep working.
func TestReportDottedStatusItems(t *testing.T) {
	var rep Report
	if err := json.Unmarshal([]byte(`{"StatusItems":{"device.operating-system.version":"14.4","management.declarations":{"configurations":[{"identifier":"x","server-token":"t","active":true,"valid":"valid"}]}}}`), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.String("device.operating-system.version") != "14.4" || len(rep.Declarations()) != 1 {
		t.Errorf("%+v", rep)
	}
}
