# Working in fleetcore

Read `ARCHITECTURE.md` first. It is the contract: the dependency table there is enforced, not advisory.

- **Never run `cargo`, `rustc` or tests on the laptop.** Build and test only with `scripts/remote.sh <your-name> <command>`, for example `scripts/remote.sh store cargo test -p fc-store`. It copies the workspace to the build VM, gives you an empty Postgres database in `DATABASE_URL`, and runs the command there. Use your own `<your-name>` every time so you do not collide with others. First builds take a few minutes.
- **Stay in your crate's directory.** Do not edit other crates, the root `Cargo.toml`, `Cargo.lock`, the migration or the proto unless your task says so. Put the dependencies you need in your own crate's `Cargo.toml` (use `name.workspace = true` when the root already lists it, a plain version otherwise). If you believe a shared file is wrong, say so in your report instead of changing it.
- **Do not run git** (no add, commit, stash, checkout, push). The coordinator commits.
- **The Go predecessor is where behavior was ported from.** It is no longer in the tree; read it at the tag `last-with-go` (`git show last-with-go:fleetcore/...`) when a question about intended behavior comes up. Port behavior, not structure.
- **Tests are part of the work.** Tests that need Postgres read `DATABASE_URL` and run the migrations themselves. `cargo clippy -p <crate> --all-targets -- -D warnings` must pass.
- **US English** in code, comments and docs. Comments say what the code cannot: why, and what rule of Apple's it follows. No narration.
- Prefer plain, fast code: no needless allocation or cloning on the device request path, set-based SQL rather than loops of statements, bounded concurrency everywhere.
- **Report when done:** the public API you made (signatures), what the tests cover and their result, and anything you did not do or are unsure of. Say plainly if something does not work.
- **Describe behavior in fleetcore's own terms.** Do not write "as NanoMDM does" or name NanoMDM, NanoDEP or MicroMDM in code comments, docs, log messages or test names; say what the rule is and, where it matters, which rule of Apple's it follows. Credit for the projects this work learned from lives in one place (the attribution notice), not scattered through the code. You still read the Go code as the reference for behavior.
