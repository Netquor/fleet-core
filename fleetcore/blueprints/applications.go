package blueprints

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// ErrBadCursor is returned for a paging cursor that is not one this server handed out.
var ErrBadCursor = errors.New("the cursor is not valid")

// ApplicationStates are the states an application can be in.
var ApplicationStates = []string{StatePending, StateApplied, StateFailed, StateRemoving, StateNA, StateLicensing}

// ValidState reports whether s is a state an application can be in.
func ValidState(s string) bool {
	for _, v := range ApplicationStates {
		if v == s {
			return true
		}
	}
	return false
}

// ApplicationQuery selects applications for the paged listings.
type ApplicationQuery struct {
	// Blueprint, if set, limits the listing to one blueprint.
	Blueprint string
	// State, if set, limits it to one state.
	State string
	// Q, if set, keeps the applications whose device ID, item ID, identifier, error or note contains it (case-insensitive, literal text).
	Q string
	// After is the cursor of the previous page.
	After string
	// Limit is the page size, at most 1000 (100 by default).
	Limit int
}

// ApplicationRow is an application with what the inventory knows of its device, so a listing can be read without looking every device up.
type ApplicationRow struct {
	Application `bson:",inline"`
	DeviceName  string `json:"device_name,omitempty"`
	Serial      string `json:"serial,omitempty"`
}

// ApplicationPage is one page of applications, ordered by blueprint, device and item.
type ApplicationPage struct {
	Applications []ApplicationRow `json:"applications"`
	// Next is the cursor of the next page, empty on the last.
	Next string `json:"next"`
}

type appCursor [3]string // blueprint, device, item

func encodeAppCursor(a Application) string {
	b, _ := json.Marshal(appCursor{a.Blueprint, a.Device, a.Item})
	return base64.RawURLEncoding.EncodeToString(b)
}

func decodeAppCursor(s string) (appCursor, error) {
	var c appCursor
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || json.Unmarshal(raw, &c) != nil {
		return c, ErrBadCursor
	}
	return c, nil
}

// ListApplications pages through applications, ordered by blueprint, device and item. The sort is covered by an index for a blueprint (with or without a state) and for a state across
// blueprints; a listing with neither is refused, so it never scans the whole collection.
func (s *Store) ListApplications(ctx context.Context, q ApplicationQuery) (*ApplicationPage, error) {
	if q.Blueprint == "" && q.State == "" {
		return nil, errors.New("a blueprint or a state is required")
	}
	n := q.Limit
	if n <= 0 || n > 1000 {
		n = 100
	}
	f := bson.D{}
	if q.Blueprint != "" {
		f = append(f, bson.E{Key: "blueprint", Value: q.Blueprint})
	}
	if q.State != "" {
		f = append(f, bson.E{Key: "state", Value: q.State})
	}
	and := bson.A{}
	if q.Q != "" {
		re := bson.Regex{Pattern: regexp.QuoteMeta(q.Q), Options: "i"}
		and = append(and, bson.D{{Key: "$or", Value: bson.A{
			bson.D{{Key: "device", Value: re}}, bson.D{{Key: "item", Value: re}}, bson.D{{Key: "identifier", Value: re}},
			bson.D{{Key: "error", Value: re}}, bson.D{{Key: "note", Value: re}},
		}}})
	}
	if q.After != "" {
		c, err := decodeAppCursor(q.After)
		if err != nil {
			return nil, err
		}
		and = append(and, bson.D{{Key: "$or", Value: bson.A{
			bson.D{{Key: "blueprint", Value: bson.D{{Key: "$gt", Value: c[0]}}}},
			bson.D{{Key: "blueprint", Value: c[0]}, {Key: "device", Value: bson.D{{Key: "$gt", Value: c[1]}}}},
			bson.D{{Key: "blueprint", Value: c[0]}, {Key: "device", Value: c[1]}, {Key: "item", Value: bson.D{{Key: "$gt", Value: c[2]}}}},
		}}})
	}
	if len(and) > 0 {
		f = append(f, bson.E{Key: "$and", Value: and})
	}
	cur, err := s.db.Collection(cApplied).Find(ctx, s.scope(f), options.Find().
		SetSort(bson.D{{Key: "blueprint", Value: 1}, {Key: "device", Value: 1}, {Key: "item", Value: 1}}).SetLimit(int64(n+1)))
	if err != nil {
		return nil, err
	}
	var apps []Application
	if err := cur.All(ctx, &apps); err != nil {
		return nil, err
	}
	page := &ApplicationPage{Applications: []ApplicationRow{}}
	if len(apps) > n {
		apps = apps[:n]
		page.Next = encodeAppCursor(apps[n-1])
	}
	// One lookup for the page's devices.
	keys := make(bson.A, 0, len(apps))
	seen := map[string]bool{}
	for _, a := range apps {
		if !seen[a.Device] {
			seen[a.Device] = true
			keys = append(keys, s.key(a.Device))
		}
	}
	known := map[string]Device{}
	if len(keys) > 0 {
		dc, err := s.db.Collection(cDevices).Find(ctx, s.scope(bson.D{{Key: "_id", Value: bson.D{{Key: "$in", Value: keys}}}}),
			options.Find().SetProjection(bson.D{{Key: "id", Value: 1}, {Key: "name", Value: 1}, {Key: "serial", Value: 1}}))
		if err != nil {
			return nil, err
		}
		var ds []Device
		if err := dc.All(ctx, &ds); err != nil {
			return nil, err
		}
		for _, d := range ds {
			known[d.ID] = d
		}
	}
	for _, a := range apps {
		d := known[a.Device]
		page.Applications = append(page.Applications, ApplicationRow{Application: a, DeviceName: d.Name, Serial: d.Serial})
	}
	return page, nil
}
