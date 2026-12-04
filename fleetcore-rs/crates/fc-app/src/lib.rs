//! fleetcore's use cases: one function per thing the outside world asks of the MDM.
//!
//! Use cases take domain types and return domain types. They never see HTTP, plists, protobuf or APNs: the edge
//! crates translate. Postgres is the one detail used directly (through `fc-store`), by decision: see ARCHITECTURE.md.

pub mod ports;
