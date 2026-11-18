// Package docstore is the one generic document port for fleetcore feature
// storage. A feature package holds its documents (declarations, profiles,
// policies, settings, status reports) through this port and never imports a
// database driver; adapters (MongoDB, Postgres jsonb, the in-memory reference
// in docstore/memstore) implement it and the composition root wires them.
//
// # Contract
//
// The contract below is what the conformance suite (docstore/storetest)
// executes against every adapter. A behavior that is not in the suite is not
// part of the contract.
//
// Tenancy. A Store is bound to exactly one tenant when it is made
// (Backend.Store). No method takes a tenant. Adapters enforce isolation
// inside themselves: the tenant leads every index and every query.
//
// Documents. A document is a JSON object with a string id unique within
// (tenant, collection). Bodies are stored natively (jsonb, BSON). Get returns
// a body that is semantically equal to what was stored; it is NOT byte
// identical (key order and number formatting may change). Rules enforced on
// every Put, so both engines can store and index the body: the body is a JSON
// object of at most MaxBodyBytes in valid UTF-8 and MaxBodyValues values; nesting is at most
// MaxDepth; object keys are non-empty, contain no '.', no NUL and do not
// start with '$'; keys are not duplicated; strings contain no NUL; arrays
// do not directly contain arrays; numbers are finite. Violations are
// ErrInvalid.
//
// Revisions. A new document has Rev 1 and every successful Put increments it.
// Put with a nil ifRev is an upsert. Put with ifRev = 0 means create only
// (ErrConflict if the document exists). Put with ifRev > 0 succeeds only when
// the stored revision equals it, otherwise ErrConflict (also when the
// document does not exist). Delete with a nil ifRev removes the document or
// returns ErrNotFound; with ifRev it returns ErrNotFound if absent and
// ErrConflict on a revision mismatch. After a delete the id may be reused and
// starts again at Rev 1, so a revision identifies a version of a document only
// while the id is never deleted and recreated: use IfRev with a document that
// is never deleted, or use create-only (ifRev 0), which cannot clash with a
// recreated document. (A held Rev 1 would match a recreated document.)
//
// Numbers. JSON numbers are compared as IEEE 754 doubles. Integers are exact
// up to 2^53 (MaxExactInt). A number at a declared index path, and a number
// in a filter, must satisfy |n| <= 2^53 or the call is ErrInvalid. Elsewhere
// in a body a larger number is accepted and stored, but an adapter may round
// it to the nearest double; keep identifiers above 2^53 in strings. 1, 1.0
// and 1e0 are the same number.
//
// Strings. Equality and ordering are exact: case sensitive, no Unicode
// normalization, ordered by UTF-8 byte order (code point order).
//
// Times. A time is an RFC 3339 string at a path declared with type time. It
// is compared as an instant with millisecond precision. Offsets are
// accepted; an adapter may return the string normalized to UTC.
//
// Null, missing, empty. null and a missing key are both "absent": eq(path,
// null) matches both, ne(path, null) matches only present non-null values,
// exists(path, true) matches a key that is present even when null, and
// exists(path, false) a missing key. "", 0, false, [] and {} are values, not
// absent. ne is the exact complement of eq (a missing value matches ne(path,
// "x")), and not is the exact complement of its argument. gt, gte, lt and
// lte never match an absent value or a value of another type. eq and ne
// with a null operand need a declared non-array path (an array on the path,
// or an undeclared path, is ErrInvalid: engines differ on null elements and
// on keys missing inside array elements; use exists).
//
// Paths and arrays. A path is dotted keys of [A-Za-z0-9_]+, each with at
// least one character that is not a digit (an all-digit segment is an array
// position in MongoDB and an object key elsewhere, so it is not allowed).
// A path walks through arrays implicitly (any element) and a comparison on a
// path whose value is an array matches when any element matches. Only paths
// declared with Array may meet an array; Put rejects a body whose
// non-Array declared path meets one. contains(path, v) is true when the
// value at path is an array with an element equal to the scalar v, or (v an
// object) an object element that has every key of v with an equal scalar or,
// recursively, a containing object (partial-object containment). contains is
// false when the value at path is not an array. A contains path has at most
// MaxContainsPathSegments segments and one filter at most MaxContainsLeaves
// probe leaves.
//
// Filters. eq, ne, gt, gte, lt, lte, in, exists, contains, and, or, not on
// dotted paths. No regex, no expressions, no aggregation. A zero Filter
// matches everything.
//
// Declared paths. Every path a query filters or sorts on is declared in the
// collection spec (the index registry) with its type, so both adapters index
// it. A collection is strict unless AllowUndeclared is set: filtering on an
// undeclared path is ErrUndeclaredPath. Sorting on an undeclared path is
// always ErrUndeclaredPath. A value at a declared path must be absent, null
// or of the declared type, else Put is ErrInvalid. A declared string is at
// most MaxIndexedStringBytes bytes, and one index's strings total at most
// MaxIndexKeyBytes (ErrInvalid), because a B-tree row has a size limit.
//
// Ordering and cursors. Find returns documents ordered by the sort path and
// then by id in the same direction (default: id ascending). Absent values
// sort before every value ascending and last descending. Next is an opaque
// keyset cursor: pass it as After to continue; paging is stable while
// documents are inserted between pages (nothing is returned twice, a
// document that existed throughout is not skipped).
//
// Unique indexes. A document whose unique index paths are not all present
// and non-null is not subject to that index. If the index has a partial
// filter, only documents matching it are. A violation is ErrDuplicate and
// leaves the stored document unchanged.
//
// TTL. A TTL index on a time path expires the document when that time is
// reached. Expired documents are absent: Get, Find, Count and Put (which
// creates a fresh Rev 1) never see them, even before an adapter's sweeper
// removes them.
//
// Not in the port: aggregation, cross-collection transactions, counters,
// leases and queues. Those are separate ports.
package docstore

import (
	"context"
	"encoding/json"
	"errors"
	"time"
)

// Errors returned by every adapter. Test with errors.Is.
var (
	ErrNotFound       = errors.New("docstore: not found")
	ErrConflict       = errors.New("docstore: revision conflict")
	ErrDuplicate      = errors.New("docstore: duplicate on unique index")
	ErrInvalid        = errors.New("docstore: invalid")
	ErrUndeclaredPath = errors.New("docstore: path not declared in the index registry")
)

// Limits shared by all adapters.
const (
	MaxBodyBytes = 8 << 20
	// MaxBodyValues is the most values (scalars, arrays and objects) a body
	// may hold. BSON spends up to 17 bytes on a small number that JSON writes
	// in 2, and MongoDB stops at 16 MiB, so the port caps the count instead
	// of letting one engine refuse a body another accepts.
	MaxBodyValues = 400000
	MaxDepth      = 64
	MaxIDBytes    = 512
	DefaultLimit  = 100
	MaxLimit      = 1000
	// MaxExactInt is 2^53, the largest magnitude at which every integer is
	// exactly representable as a double.
	MaxExactInt = 1 << 53
	// MaxIndexedStringBytes is the longest string a declared string path may
	// hold, and MaxIndexKeyBytes the most the longest strings of one index's
	// non-array paths may total in one document. A B-tree row has a hard size
	// limit (about 2.7 KB on Postgres, tenant and id included), so the port
	// rejects what one engine could not index.
	MaxIndexedStringBytes = 512
	MaxIndexKeyBytes      = 1536
	// MaxContainsPathSegments and MaxContainsLeaves bound contains: the path
	// has at most 7 dotted segments, and one filter has at most 256 probe
	// leaves in all its contains nodes together (an engine binds a parameter
	// per leaf).
	MaxContainsPathSegments = 7
	MaxContainsLeaves       = 256
	// MaxBSONBytes is the most a stored document may take in the MongoDB
	// adapter (BSON is larger than JSON for small numbers; the server stops
	// at 16 MiB). Bodies under 1 MiB can never reach it.
	MaxBSONBytes = 15 << 20
)

// Rev is a document revision. The first write is Rev 1.
type Rev int64

// Document is a stored document. Put returns the Document without Body.
type Document struct {
	ID        string
	Rev       Rev
	Body      json.RawMessage
	UpdatedAt time.Time
}

// Cursor is an opaque keyset position. The empty cursor is the start (as
// After) or the end (as Page.Next).
type Cursor string

// Sort names a declared, non-array path. The zero Sort orders by id.
// Desc reverses both the path and the id tie-break.
type Sort struct {
	Path string
	Desc bool
}

// Query selects documents. Limit 0 means DefaultLimit.
type Query struct {
	Filter Filter
	Sort   Sort
	Limit  int
	After  Cursor
}

// Page is one page of results. Next is empty on the last page.
type Page struct {
	Docs []Document
	Next Cursor
}

// Collection is one collection of documents inside one tenant.
type Collection interface {
	Get(ctx context.Context, id string) (Document, error)
	Put(ctx context.Context, id string, body json.RawMessage, ifRev *Rev) (Document, error)
	Delete(ctx context.Context, id string, ifRev *Rev) error
	Find(ctx context.Context, q Query) (Page, error)
	Count(ctx context.Context, f Filter) (int64, error)
}

// Store is bound to one tenant. Collection returns ErrInvalid for a name that
// was not declared when the backend was made.
type Store interface {
	Collection(name string) (Collection, error)
}

// Backend is one database holding many tenants. Store binds a tenant
// (non-empty, valid UTF-8, no NUL or 0x1f, at most MaxIDBytes) and fails with
// ErrInvalid otherwise.
type Backend interface {
	Store(tenant string) (Store, error)
}

// TB is the subset of testing.TB that factories use, so this package does
// not import testing. *testing.T and *testing.B satisfy it.
type TB interface {
	Helper()
	Cleanup(func())
	Fatalf(format string, args ...any)
	Logf(format string, args ...any)
	Name() string
}

// Factory makes a fresh, isolated Backend (a scratch database or collection
// prefix, dropped by t.Cleanup) that holds the given collection specs. The
// conformance suite calls it once per Run.
type Factory func(t TB, specs ...CollectionSpec) Backend

// PtrRev returns a pointer to r, for the ifRev arguments.
func PtrRev(r Rev) *Rev { return &r }

// ValidID reports whether id is acceptable as a document id or tenant.
func ValidID(id string) error { return validName("id", id) }
