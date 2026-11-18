# docstore

One generic document port for fleetcore feature storage, three adapters, one conformance suite.

| Package | What it is |
| --- | --- |
| `docstore` | The port: `Backend`, `Store` (bound to one tenant), `Collection`; the portable filter, the index registry (`CollectionSpec`), the contract in the package comment. No driver imports. |
| `docstore/storetest` | The conformance suite. A behavior that is not a row there is not part of the contract. |
| `docstore/memstore` | In-memory reference adapter and oracle for differential tests. |
| `docstore/mongo` | MongoDB adapter (mongo-driver v2). |
| `docstore/postgres` | PostgreSQL adapter (pgx v5, `jsonb`). |
| `docstore/conformance` | Runs the suite on every adapter in one go and compares the adapters with each other on a random corpus. |

The composition root builds one adapter and hands `docstore.Backend` to the feature packages.

```go
pool, _ := pgxpool.New(ctx, url)
be, err := postgres.New(ctx, pool, specs, postgres.WithSchema("fleet"))
go be.RunSweeper(ctx, time.Minute, logErr)   // Postgres has no TTL; MongoDB does not need this
store, _ := be.Store(tenant)                 // tenant fixed here, no method takes one
c, _ := store.Collection("ddm_declarations")
```

## Running the tests

```
MONGO_TEST_URI='mongodb://127.0.0.1:27018/?replicaSet=rs0&directConnection=true' \
PG_TEST_URL='postgres://postgres:secret@127.0.0.1:55433/postgres' \
go test ./docstore/...
```

Each run makes its own scratch database (MongoDB, `docstore_test_<random>`) or schema (Postgres, `docstore_test_<random>`) and drops it afterwards. A DB test whose variable is unset is skipped with a message; count skips in `go test -v` output (`SKIP`) and treat any as a failure.

## The Postgres adapter

One table per collection, `docs_<name>`:

```
tenant text COLLATE "C", id text COLLATE "C", rev bigint, doc jsonb, updated_at timestamptz,
PRIMARY KEY (tenant, id), CHECK (jsonb_typeof(doc) = 'object')
```

| Registry | Postgres |
| --- | --- |
| Index on a non-array path | B-tree expression index, tenant first, on the typed path: `((doc #>> '{a,b}')::numeric)`, `(((doc #>> '{a}') COLLATE "C"))`, `((doc #>> '{a}')::boolean)`, `(docstore_ts(doc #>> '{a}'))`. A single-path index ends in `id`, so equality, range and keyset paging walk the index in order (`NULLS FIRST` ascending, so a backward scan gives the descending order the contract wants). |
| Compound index | `(tenant, expr1, expr2, ...)`; array paths of it are left to the GIN index. |
| `Unique` | `CREATE UNIQUE INDEX` on the same expressions without `id`. Postgres treats a NULL key column as distinct, which is the contract's "absent or null is exempt". |
| `Partial` | `WHERE <predicate>` rendered from the same filter translator with escaped literals. Postgres accepts `or` and `not` here; MongoDB does not. A query uses the index when its filter implies the predicate. |
| `Array` path, `contains`, eq/in on arrays | One GIN `(tenant, doc jsonb_path_ops)` per collection that has an array path (tenant leads when `btree_gin` can be installed, else `doc` alone; `Backend.TenantLeadsGIN()`). `eq`/`in` become one `doc @? '$."a"."b"[*] ? (@ == "x")'` (exact in lax mode, indexable); `contains` adds the exact `@>` shapes as a recheck. |
| `TTL` | No native TTL. Every read and write compares the time with the backend clock (an expired document is absent), `Sweep` deletes in batches of 1000 across all tenants through a partial index on the expiry, and a unique-key clash with an expired document triggers a tenant-scoped delete and one retry. Run `RunSweeper`. |
| Schema management | One transaction under `pg_advisory_xact_lock`: `CREATE SCHEMA/TABLE/INDEX ... IF NOT EXISTS` plus the `docstore_schema(collection, version, defs, updated_at)` table that records the layout version and each index definition. A changed definition is an error (as MongoDB refuses a conflicting index); a layout newer than the adapter is refused. Adding an index builds it at the next start (blocking writes on a large table: build big ones by hand first with the same name and definition). Indexes removed from the registry are not dropped. |

Every value and every path reaches the server as a bound parameter with an explicit cast (`$2::text[]` for `#>>`, `$3::numeric`, `$4::jsonpath`), never concatenated into SQL; statements run with the unnamed-statement protocol so the planner sees the bound values as constants and matches the expression indexes. `docstore/postgres/explain_test.go` loads 10,000 documents and fails if any declared-path query of the suite's collections (eq, in, ranges, or, nested paths, times, sorts, keyset pages in both directions, contains, eq/in on array paths, unique and partial keys) shows a sequential scan, misses its index, or sorts where an index gives the order. `Backend.Explain` returns the plan of a `Find`.

What is not indexed: `ne` and `not` (complements), `exists`, comparisons (`gt`..`lte`) and time equality on **array** paths, and any filter on an undeclared path of an `AllowUndeclared` collection other than `eq`/`in`/`contains`. They are exact but run as a filter over the tenant's rows. `contains` supports paths of at most 7 segments (the exact check tries every object-or-array shape of the segments, 2^(n-1) of them). This is a portable limit of the port (`MaxContainsPathSegments`), as is the cap of 256 probe leaves per filter (`MaxContainsLeaves`): both adapters return `ErrInvalid` before any query runs.

**After a bulk load run `Backend.Analyze`** (`VACUUM (ANALYZE)` on each table; `RunSweeper` does it once when it starts). Before it the GIN statistics are stale and the planner chooses a sequential scan for `contains` and for eq/in on array paths, which detoasts every row: with 10,000 documents of 4 KB, 58 to 70 ms a query against about 18 ms after (`contains` with limit 1: 60 ms against 3 ms). `TestExplainToastedBodiesAfterAnalyze` pins it. A schema is checked at start: two generated relation names that collide (collection `a` with index `b_c` and collection `a_b` with index `c` are both `docs_a_b_c`; an index named `gin` or `pkey`; a TTL index `x` and an index `x_ttl`) are `ErrInvalid`, since `CREATE ... IF NOT EXISTS` would otherwise skip the second object silently. Index definitions are stored without the schema name, so a renamed or restored schema starts. `postgres.New` builds missing indexes without `CONCURRENTLY`, so a new index on a large table can take minutes: the server's timeout for that step is `FLEETCORE_PG_INIT_TIMEOUT` (default 15m) and `WithLogf` reports each object as it is ensured.

## Compatibility: what had to be papered over

Both adapters (and memstore) agree on every row of the suite and on 700 random filters with paged sorts over 300 documents (`TestAdaptersAgree`). Where the engines could not be made to agree, the port does not promise an answer: it refuses the input with `ErrInvalid` on every adapter (the first six rows below), so a registry or a query that works on one backend works on the other.

| Case | Why engines differ | Port rule (all adapters, suite row) |
| --- | --- | --- |
| `eq`/`ne` with a null operand on an array path, or on an undeclared path (which may hold arrays) | a null element of an array, and a key missing inside some elements, count as null in MongoDB but not in memstore or Postgres, and the three disagreed (149, 124 and 159 matches on one corpus) | `ErrInvalid`; use `exists`. A declared non-array path keeps null semantics. (`filter/null_operands_need_declared_scalar_path`) |
| Path segment of only digits (`ui.0`, `a.0.k`) | a positional array index in MongoDB, an object key in Postgres and memstore | `ErrInvalid` for filters and contains probes. A segment needs one non-digit. (`input/numeric_path_segments`) |
| A declared string over about 2.7 KB of incompressible text | Postgres cannot index a B-tree row that large (SQLSTATE 54000); MongoDB can | A declared string is at most 512 bytes and one index's strings total at most 1536 (`MaxIndexedStringBytes`, `MaxIndexKeyBytes`, with tenant and id still under the limit). SQLSTATE 54000 is also mapped to `ErrInvalid`. (`input/indexed_string_limits`) |
| Body with 1.3 million small numbers (2.6 MB of JSON) | BSON writes each in up to 17 bytes and MongoDB stops at 16 MiB (`BSONObjectTooLarge`); Postgres and memstore stored it | At most `MaxBodyValues` (400,000) values per body; the Mongo adapter also measures the stored form of a 1 MiB or larger body against 15 MiB and maps server code 10334. (`input/body_value_limit`) |
| `contains` with a path of 8 or more segments, or hundreds of probe leaves | Postgres builds 2^(n-1) shape tests per path and binds a parameter per leaf (limit 65,535) | At most 7 segments and 256 probe leaves per filter. (`filter/contains_limits`) |
| Generated Postgres relation names | MongoDB scopes an index name to its collection | Collisions between table, primary key, index, TTL and GIN names are `ErrInvalid` at `postgres.New` (`TestRelationNamesDoNotCollide`) |

The remaining rows are differences the adapters absorb:

| Behavior (contract) | MongoDB | PostgreSQL | What the adapter does |
| --- | --- | --- | --- |
| null versus missing | `{p: null}` matches both; `$exists` tells them apart | `#>>` yields SQL NULL for both; `#>` yields jsonb `null` for a null and SQL NULL for a missing key | eq/ne null use `IS [NOT] NULL` on the typed expression; `exists` uses `#>` (jsonpath for array paths). SQL's three-valued logic is contained: every condition is "TRUE exactly when matched", and `not` wraps it as `NOT COALESCE(x, FALSE)`, so `not` is the exact complement and a missing value matches `ne`. |
| String order | binary, code point order | the database default collation (libc, ICU): not byte order on most installs. The test server here is an Alpine image where it happens to equal byte order, which would hide the problem | `COLLATE "C"` on the `id` and `tenant` columns and on every string expression, in the indexes and in the queries (an index is only usable when the query uses the same collation). Strings compare byte for byte; the suite's "strings exact" row and the cross-adapter run pin it. |
| Numbers | int64 and double, compared by value | `jsonb` keeps arbitrary-precision numerics: `0.10000000000000000555` and `0.1` are two values, `1e300` is stored as 301 digits | The body is re-encoded before storing: every number becomes the shortest decimal of its double (`1`, `1.0`, `1e0`, `10e-1` all `1`, `-0` is `0`), and filter operands are bound as the same text cast to `numeric`. Beyond 2^53 outside a declared path a number is rounded to the nearest double, as on MongoDB. Large and small exponents come back as plain decimals (`1e300` returns as a 301-digit number): equal as JSON, long as text. |
| Times | shadow dates under `k`, millisecond truncation in Go | an `IMMUTABLE` function `docstore_ts(text)` cuts fractional digits past the third (Postgres would round `.9999999` up to the next second), accepts a comma separator, and does not depend on the session time zone; it is the indexed expression | Same instants as MongoDB. **Difference:** Postgres has no year 0, so a time with year `0000` is `ErrInvalid` on Postgres and accepted on MongoDB and memstore. Keep real times in 0001..9999. |
| Body round trip | BSON, keys sorted, no whitespace | `jsonb`: keys reordered (by length, then bytes), `{"a": 1}` with spaces | The contract already says semantically equal, not byte equal; nothing signed byte for byte belongs in a document (keep it `TEXT`, per DOCUMENT-FIRST-STORAGE). |
| Arrays and implicit walking | multikey indexes, `$elemMatch` | `jsonb` containment is shape sensitive (`{"a":{"b":1}}` does not contain `{"a":[{"b":1}]}`) | Paths cross arrays through lax jsonpath for eq/in, and through the full set of object-or-array shapes for the exact part of `contains`. The edge table in `TestEdgesAgainstReference` (arrays inside elements, null and scalar where an array is expected, time arrays) and `TestHostileValues` check it against memstore. |
| Unique with `null`/missing keys | partial index on "all key paths hold a value of the type" | default NULLS DISTINCT | Same result. A unique index may not use an array path in either adapter. |
| Partial index filter | only `eq`, `exists(true)`, `and` (MongoDB rule) | any of `eq`, `exists`, `and`, `or`, `not` | The registry accepts what Postgres accepts, so a registry written for both must stay inside the MongoDB subset. |
| Compound index with several array paths | refused (parallel arrays) | the array paths are left to GIN | The registry rule for MongoDB (one array path per index) also holds for Postgres in practice. |
| TTL | native TTL index, deletion lags up to a minute | `Sweep` / `RunSweeper` | Reads never see an expired document in either; the deletion lag only matters for space. |
| Revision after delete | the id restarts at Rev 1 | the id restarts at Rev 1 | Same in both, so a held `IfRev` of 1 can match a recreated document (ABA). Use `IfRev` only on a document that is never deleted, or use create-only (`ifRev` 0); the vault does. |
| `UpdatedAt` | milliseconds | microseconds in the column, written at millisecond precision | Both write the backend clock truncated to the millisecond. |
| Concurrent unique upserts | `_id` race retried | `INSERT ... ON CONFLICT (tenant, id)` | One winner, the loser gets `ErrDuplicate` (suite rows `unique/concurrent`, `concurrency/*`). |
