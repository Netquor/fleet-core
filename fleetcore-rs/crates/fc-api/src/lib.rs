//! Generated protobuf messages, Connect server traits and clients for `proto/fleetcore/v1/fleetcore.proto`.
//!
//! Nothing here is hand-written: `build.rs` runs `connectrpc-build` over the proto and this crate re-exports the
//! result as [`v1`]. Messages are `buffa` types, well-known types such as `google.protobuf.Timestamp` come from
//! `buffa-types`, and `connectrpc` is re-exported so users need not pin a second copy.
//!
//! # Serving a service
//!
//! A service is a trait (`v1::SystemService`) with one `async fn` per RPC. Implement it, register it on a
//! [`connectrpc::Router`] with `add_service(Arc<impl Trait>)`, merge the routers of all services, and mount the result
//! in axum as the fallback service (a Connect router claims every path, so only one can be mounted per axum router).
//!
//! ```no_run
//! use std::sync::Arc;
//! use connectrpc::{RequestContext, Response, Router, ServiceRequest, ServiceResult};
//! use fc_api::v1::{SystemService, VersionRequest, VersionResponse};
//!
//! struct System;
//!
//! // Returning the concrete `ServiceResult<T>` narrows the trait's `impl Encodable<T>`; allow the lint.
//! #[allow(refining_impl_trait)]
//! impl SystemService for System {
//!     async fn version(
//!         &self,
//!         _ctx: RequestContext,
//!         _request: ServiceRequest<'_, VersionRequest>,
//!     ) -> ServiceResult<VersionResponse> {
//!         Response::ok(VersionResponse { version: "1.0.0".into(), ..Default::default() })
//!     }
//! }
//!
//! # async fn run() -> std::io::Result<()> {
//! let connect = Router::new().add_service(Arc::new(System));
//! let app = axum::Router::new()
//!     .route("/healthz", axum::routing::get(|| async { "ok" }))
//!     .fallback_service(connect.into_axum_service());
//! let listener = tokio::net::TcpListener::bind("127.0.0.1:8080").await?;
//! axum::serve(listener, app).await
//! # }
//! ```
//!
//! Server-streaming methods return `Response::stream_ok(stream)` where the stream yields `Result<Item, ConnectError>`.
//! Errors are `connectrpc::error::ConnectError` values such as `ConnectError::not_found("...")`.
//!
//! # Calling a service
//!
//! `v1::SystemServiceClient::new(connectrpc::client::HttpClient::plaintext(), ClientConfig::new(uri))`, then
//! `client.version(VersionRequest::default()).await?`. Plain HTTP works too:
//! `curl -H 'content-type: application/json' -d '{}' http://host/fleetcore.v1.SystemService/Version`.
//!
//! See `tests/roundtrip.rs` for a working server and client of both a unary and a streaming method.

pub use buffa;
pub use buffa_types;
pub use connectrpc;

mod generated {
    connectrpc::include_generated!();
}

pub use generated::fleetcore::v1;
