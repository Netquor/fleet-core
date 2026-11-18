package storetest

import (
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"

	"github.com/netquor/fleetcore/docstore"
)

func (e *env) page(c docstore.Collection, q docstore.Query) docstore.Page {
	e.t.Helper()
	pg, err := c.Find(e.ctx, q)
	if err != nil {
		e.t.Fatalf("Find %+v: %v", q, err)
	}
	return pg
}

func pageIDs(pg docstore.Page) []string {
	out := []string{}
	for _, d := range pg.Docs {
		out = append(out, d.ID)
	}
	return out
}

// allPages follows cursors to the end.
func (e *env) allPages(c docstore.Collection, q docstore.Query) []string {
	e.t.Helper()
	var out []string
	for i := 0; ; i++ {
		pg := e.page(c, q)
		out = append(out, pageIDs(pg)...)
		if pg.Next == "" {
			return out
		}
		if i > 1000 {
			e.t.Fatalf("paging did not terminate")
		}
		q.After = pg.Next
	}
}

func (e *env) sortFixture() docstore.Collection {
	c := e.col("items")
	e.put(c, "a", m{"qty": 3})
	e.put(c, "b", m{"qty": 1})
	e.put(c, "c", m{"qty": 2})
	e.put(c, "d", m{"qty": 3})
	e.put(c, "e", m{"qty": 1})
	e.put(c, "f", m{"name": "no qty"})
	e.put(c, "g", m{"qty": nil})
	e.put(c, "h", m{"qty": 2})
	return c
}

func testSort(e *env) {
	c := e.sortFixture()
	q := docstore.Query{Sort: docstore.Sort{Path: "qty"}}
	if got, want := pageIDs(e.page(c, q)), strings.Split("f,g,b,e,c,h,a,d", ","); !reflect.DeepEqual(got, want) {
		e.t.Fatalf("qty asc = %v, want %v (absent first, ties by id)", got, want)
	}
	q.Sort.Desc = true
	if got, want := pageIDs(e.page(c, q)), strings.Split("d,a,h,c,e,b,g,f", ","); !reflect.DeepEqual(got, want) {
		e.t.Fatalf("qty desc = %v, want %v (absent last, ties by id descending)", got, want)
	}
	if got, want := pageIDs(e.page(c, docstore.Query{})), strings.Split("a,b,c,d,e,f,g,h", ","); !reflect.DeepEqual(got, want) {
		e.t.Fatalf("default order = %v, want id ascending", got)
	}
	if got, want := pageIDs(e.page(c, docstore.Query{Sort: docstore.Sort{Desc: true}})), strings.Split("h,g,f,e,d,c,b,a", ","); !reflect.DeepEqual(got, want) {
		e.t.Fatalf("id desc = %v", got)
	}
	got := pageIDs(e.page(c, docstore.Query{Filter: docstore.Gt("qty", 1), Sort: docstore.Sort{Path: "qty", Desc: true}}))
	if want := strings.Split("d,a,h,c", ","); !reflect.DeepEqual(got, want) {
		e.t.Fatalf("filtered desc = %v, want %v", got, want)
	}
	pg := e.page(c, docstore.Query{Sort: docstore.Sort{Path: "qty"}, Limit: 3})
	if got := pageIDs(pg); !reflect.DeepEqual(got, []string{"f", "g", "b"}) || pg.Next == "" {
		e.t.Fatalf("limit 3 = %v next %q", got, pg.Next)
	}
	// bool and string sorts
	f := e.sub("fixture").fixture()
	if got, want := pageIDs(e.page(f, docstore.Query{Sort: docstore.Sort{Path: "active"}})), strings.Split("d4,d2,d1,d3,d5", ","); !reflect.DeepEqual(got, want) {
		e.t.Fatalf("active asc = %v, want %v", got, want)
	}
	if got, want := pageIDs(e.page(f, docstore.Query{Sort: docstore.Sort{Path: "name", Desc: true}})), strings.Split("d3,d4,d2,d1,d5", ","); !reflect.DeepEqual(got, want) {
		e.t.Fatalf("name desc = %v, want %v", got, want)
	}
	if got, want := pageIDs(e.page(f, docstore.Query{Sort: docstore.Sort{Path: "profile.address.city"}})), strings.Split("d4,d5,d2,d1,d3", ","); !reflect.DeepEqual(got, want) {
		e.t.Fatalf("city asc = %v, want %v", got, want)
	}
	// Bad sorts.
	_, err := c.Find(e.ctx, docstore.Query{Sort: docstore.Sort{Path: "nickname"}})
	e.wantErr(err, docstore.ErrUndeclaredPath, "sort on an undeclared path")
	_, err = c.Find(e.ctx, docstore.Query{Sort: docstore.Sort{Path: "tags"}})
	e.wantErr(err, docstore.ErrInvalid, "sort on an array path")
	_, err = c.Find(e.ctx, docstore.Query{Sort: docstore.Sort{Path: "a b"}})
	e.wantErr(err, docstore.ErrInvalid, "sort on a malformed path")
}

func testSortAbsent(e *env) {
	c := e.sortFixture()
	for _, desc := range []bool{false, true} {
		for _, limit := range []int{1, 2, 3, 5} {
			q := docstore.Query{Sort: docstore.Sort{Path: "qty", Desc: desc}, Limit: limit}
			want := "f,g,b,e,c,h,a,d"
			if desc {
				want = "d,a,h,c,e,b,g,f"
			}
			if got := e.allPages(c, q); strings.Join(got, ",") != want {
				e.t.Fatalf("paging qty desc=%v limit=%d = %v, want %s", desc, limit, got, want)
			}
		}
	}
}

func testKeysetStable(e *env, desc bool) {
	c := e.col("items")
	qty := map[string]int{}
	set := func(id string, q int) {
		qty[id] = q
		e.put(c, id, m{"qty": q})
	}
	for i := 0; i < 40; i++ {
		set(fmt.Sprintf("p%02d", i), i%5)
	}
	q := docstore.Query{Sort: docstore.Sort{Path: "qty", Desc: desc}, Limit: 7}
	first := e.page(c, q)
	if len(first.Docs) != 7 || first.Next == "" {
		e.t.Fatalf("first page: %d docs, next %q", len(first.Docs), first.Next)
	}
	var behind, ahead []string
	var deleted string
	if !desc {
		// first page ends at (0, p30)
		behind = []string{"p-behind", "q-behind"}
		set("p-behind", 0)
		set("q-behind", -1)
		ahead = []string{"p99", "x-ahead"}
		set("p99", 0)
		set("x-ahead", 4)
		deleted = "p35"
	} else {
		// first page ends at (4, p09)
		behind = []string{"zzz", "y"}
		set("zzz", 4)
		set("y", 5)
		ahead = []string{"p00x", "a-ahead"}
		set("p00x", 4)
		set("a-ahead", -1)
		deleted = "p04"
	}
	if err := c.Delete(e.ctx, deleted, nil); err != nil {
		e.t.Fatal(err)
	}
	delete(qty, deleted)
	// Updating an already returned document must not resurface it ahead.
	e.put(c, pageIDs(first)[0], m{"qty": qty[pageIDs(first)[0]]})

	got := pageIDs(first)
	q.After = first.Next
	rest := e.allPages(c, q)
	got = append(got, rest...)

	seen := map[string]bool{}
	for _, id := range got {
		if seen[id] {
			e.t.Fatalf("%s returned twice: %v", id, got)
		}
		seen[id] = true
	}
	want := map[string]bool{}
	for i := 0; i < 40; i++ {
		want[fmt.Sprintf("p%02d", i)] = true
	}
	delete(want, deleted)
	for _, id := range ahead {
		want[id] = true
	}
	for id := range want {
		if !seen[id] {
			e.t.Fatalf("%s was skipped (desc=%v)", id, desc)
		}
	}
	for id := range seen {
		if !want[id] {
			e.t.Fatalf("%s should not have been returned (desc=%v)", id, desc)
		}
	}
	for _, id := range behind {
		if seen[id] {
			e.t.Fatalf("%s was inserted behind the cursor and must not appear", id)
		}
	}
	// The whole sequence is in order.
	less := func(a, b string) bool {
		if qty[a] != qty[b] {
			if desc {
				return qty[a] > qty[b]
			}
			return qty[a] < qty[b]
		}
		if desc {
			return a > b
		}
		return a < b
	}
	if !sort.SliceIsSorted(got, func(i, j int) bool { return less(got[i], got[j]) }) {
		e.t.Fatalf("pages are not in order: %v", got)
	}
}

func testLimitsAndCursors(e *env) {
	c := e.col("items")
	for i := 0; i < 105; i++ {
		e.put(c, fmt.Sprintf("k%03d", i), m{"qty": i})
	}
	pg := e.page(c, docstore.Query{})
	if len(pg.Docs) != docstore.DefaultLimit || pg.Next == "" {
		e.t.Fatalf("default page: %d docs, next %q", len(pg.Docs), pg.Next)
	}
	pg2 := e.page(c, docstore.Query{After: pg.Next})
	if len(pg2.Docs) != 5 || pg2.Next != "" || pg2.Docs[0].ID != "k100" {
		e.t.Fatalf("second page: %v next %q", pageIDs(pg2), pg2.Next)
	}
	if n := len(e.page(c, docstore.Query{Limit: docstore.MaxLimit}).Docs); n != 105 {
		e.t.Fatalf("max limit page has %d docs", n)
	}
	// A page that ends exactly at the end has no cursor.
	ten := docstore.Lt("qty", 10)
	pg = e.page(c, docstore.Query{Filter: ten, Limit: 10})
	if len(pg.Docs) != 10 || pg.Next != "" {
		e.t.Fatalf("exact page: %d docs next %q", len(pg.Docs), pg.Next)
	}
	pg = e.page(c, docstore.Query{Filter: ten, Limit: 5})
	if len(pg.Docs) != 5 || pg.Next == "" {
		e.t.Fatalf("half page: %d docs next %q", len(pg.Docs), pg.Next)
	}
	pg = e.page(c, docstore.Query{Filter: ten, Limit: 5, After: pg.Next})
	if len(pg.Docs) != 5 || pg.Next != "" {
		e.t.Fatalf("second half page: %d docs next %q", len(pg.Docs), pg.Next)
	}
	if pg := e.page(c, docstore.Query{Filter: docstore.Eq("qty", -5)}); len(pg.Docs) != 0 || pg.Next != "" {
		e.t.Fatalf("empty result: %+v", pg)
	}
	for _, l := range []int{-1, docstore.MaxLimit + 1} {
		_, err := c.Find(e.ctx, docstore.Query{Limit: l})
		e.wantErr(err, docstore.ErrInvalid, fmt.Sprintf("limit %d", l))
	}
	// Bad and foreign cursors.
	byQty := e.page(c, docstore.Query{Sort: docstore.Sort{Path: "qty"}, Limit: 2})
	byID := e.page(c, docstore.Query{Limit: 2})
	bad := []docstore.Query{
		{After: "!!!"},
		{After: "bm90LWpzb24"},
		{After: docstore.Cursor(strings.Repeat("A", 40))},
		{Sort: docstore.Sort{Path: "price"}, After: byQty.Next},
		{Sort: docstore.Sort{Path: "qty", Desc: true}, After: byQty.Next},
		{Sort: docstore.Sort{Path: "qty"}, After: byID.Next},
		{After: byQty.Next},
	}
	for _, q := range bad {
		_, err := c.Find(e.ctx, q)
		if !errors.Is(err, docstore.ErrInvalid) {
			e.t.Fatalf("Find with cursor %q = %v, want ErrInvalid", q.After, err)
		}
	}
	// A cursor survives the deletion of the document it points at.
	pg = e.page(c, docstore.Query{Limit: 3})
	last := pg.Docs[2].ID
	if err := c.Delete(e.ctx, last, nil); err != nil {
		e.t.Fatal(err)
	}
	next := e.page(c, docstore.Query{Limit: 3, After: pg.Next})
	if got := pageIDs(next); !reflect.DeepEqual(got, []string{"k003", "k004", "k005"}) {
		e.t.Fatalf("after deleting the cursor document: %v", got)
	}
}

func testCount(e *env) {
	c := e.fixture()
	n, err := c.Count(e.ctx, docstore.Filter{})
	if err != nil || n != 5 {
		e.t.Fatalf("Count all = %d, %v", n, err)
	}
	cases := []struct {
		f    docstore.Filter
		want int64
	}{
		{docstore.Eq("active", true), 3},
		{docstore.Gt("qty", 100), 0},
		{docstore.Contains("tags", "red"), 2},
		{docstore.Or(docstore.Eq("name", "alpha"), docstore.Eq("qty", 3)), 3},
		{docstore.Not(docstore.Exists("opt", true)), 2},
	}
	for _, tc := range cases {
		if n, err := c.Count(e.ctx, tc.f); err != nil || n != tc.want {
			e.t.Fatalf("Count %v = %d, %v, want %d", tc.f, n, err, tc.want)
		}
	}
	// Count is not limited by page size.
	big := e.col("lenient")
	for i := 0; i < docstore.DefaultLimit+30; i++ {
		e.put(big, fmt.Sprintf("n%03d", i), m{"n": i})
	}
	if n, err := big.Count(e.ctx, docstore.Filter{}); err != nil || n != docstore.DefaultLimit+30 {
		e.t.Fatalf("Count over default limit = %d, %v", n, err)
	}
	if err := c.Delete(e.ctx, "d1", nil); err != nil {
		e.t.Fatal(err)
	}
	if n, _ := c.Count(e.ctx, docstore.Filter{}); n != 4 {
		e.t.Fatalf("Count after delete = %d", n)
	}
}
