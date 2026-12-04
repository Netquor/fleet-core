//! A server and a client in one process, over real TCP on 127.0.0.1.

use std::net::SocketAddr;
use std::sync::Arc;

use connectrpc::client::{CallOptions, ClientConfig, HttpClient};
use connectrpc::error::{ConnectError, ErrorCode};
use connectrpc::{RequestContext, Response, Router, ServiceRequest, ServiceResult, ServiceStream};
use fc_api::v1::*;
use futures::stream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct System;

// Writing the concrete `ServiceResult<T>` narrows the trait's `impl Encodable<T>` return type; that is intended.
#[allow(refining_impl_trait)]
impl SystemService for System {
    async fn version(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, VersionRequest>,
    ) -> ServiceResult<VersionResponse> {
        Response::ok(VersionResponse { version: "1.2.3".into(), ..Default::default() })
    }
}

struct Events;

#[allow(refining_impl_trait)]
impl EventService for Events {
    async fn stream(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, StreamEventsRequest>,
    ) -> ServiceResult<ServiceStream<EventBatch>> {
        // The API key check: headers come from the request context.
        match ctx.header("x-api-key").and_then(|v| v.to_str().ok()) {
            Some("secret") => {}
            _ => return Err(ConnectError::unauthenticated("missing or wrong x-api-key")),
        }
        let shard = request.shard;
        if shard >= 64 {
            return Err(ConnectError::invalid_argument("shard out of range"));
        }
        // The returned stream must be 'static: it owns what it needs and borrows nothing from `request`.
        let batches = (1..=2u64).map(move |n| {
            Ok(EventBatch {
                events: vec![Event {
                    kind: "idle".into(),
                    enrollment_id: format!("shard{shard}-event{n}"),
                    ..Default::default()
                }],
                cursor: EventCursor { txid: 100, seq: n, ..Default::default() }.into(),
                ..Default::default()
            })
        });
        Response::stream_ok(stream::iter(batches))
    }

    async fn describe(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, DescribeEventsRequest>,
    ) -> ServiceResult<DescribeEventsResponse> {
        Err(ConnectError::unavailable("not ready"))
    }
}

async fn serve() -> SocketAddr {
    let connect = Router::new().add_service(Arc::new(System)).add_service(Arc::new(Events));
    let app = axum::Router::new()
        .route("/healthz", axum::routing::get(|| async { "ok" }))
        .fallback_service(connect.into_axum_service());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

fn config(addr: SocketAddr) -> ClientConfig {
    ClientConfig::new(format!("http://{addr}").parse().unwrap())
}

#[tokio::test]
async fn unary_and_stream_with_generated_client() {
    let addr = serve().await;

    let system = SystemServiceClient::new(HttpClient::plaintext(), config(addr));
    let reply = system.version(VersionRequest::default()).await.unwrap();
    assert_eq!(reply.view().version, "1.2.3");

    let events = EventServiceClient::new(HttpClient::plaintext(), config(addr));
    let keyed = || CallOptions::default().with_header("x-api-key", "secret");
    let request = StreamEventsRequest { shard: 3, ..Default::default() };

    let mut stream = events.stream_with_options(request.clone(), keyed()).await.unwrap();
    let mut seqs = Vec::new();
    while let Some(batch) = stream.message().await.unwrap() {
        let batch = batch.to_owned_message();
        assert_eq!(batch.events.len(), 1);
        assert_eq!(batch.events[0].enrollment_id, format!("shard3-event{}", batch.cursor.seq));
        seqs.push(batch.cursor.seq);
    }
    assert_eq!(seqs, [1, 2]);

    // Errors: no key is unauthenticated, a bad shard is invalid argument, and an unary handler can say unavailable.
    let failure = |result: Result<_, ConnectError>| match result {
        Ok(_) => panic!("expected an error"),
        Err(e) => e.code,
    };
    let no_key = events.stream(request.clone()).await;
    let code = match no_key {
        Err(e) => e.code,
        // The error may arrive as the first message of the stream instead of as the call's result.
        Ok(mut s) => failure(s.message().await.map(|_| ())),
    };
    assert_eq!(code, ErrorCode::Unauthenticated);

    let bad = StreamEventsRequest { shard: 99, ..Default::default() };
    let code = match events.stream_with_options(bad, keyed()).await {
        Err(e) => e.code,
        Ok(mut s) => failure(s.message().await.map(|_| ())),
    };
    assert_eq!(code, ErrorCode::InvalidArgument);

    let code = failure(events.describe(DescribeEventsRequest::default()).await.map(|_| ()));
    assert_eq!(code, ErrorCode::Unavailable);
}

#[tokio::test]
async fn plain_http_json_post() {
    let addr = serve().await;
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    let request = format!(
        "POST /fleetcore.v1.SystemService/Version HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n\
         Content-Length: 2\r\nConnection: close\r\n\r\n{{}}"
    );
    tcp.write_all(request.as_bytes()).await.unwrap();
    let mut raw = String::new();
    tcp.read_to_string(&mut raw).await.unwrap();

    assert!(raw.starts_with("HTTP/1.1 200"), "{raw}");
    assert!(raw.to_ascii_lowercase().contains("content-type: application/json"), "{raw}");
    // The body may be chunk-framed; take the JSON object out of it.
    let (start, end) = (raw.find("\r\n\r\n").unwrap() + 4, raw.rfind('}').unwrap());
    let body_start = start + raw[start..].find('{').unwrap();
    let body: serde_json::Value = serde_json::from_str(&raw[body_start..=end]).unwrap();
    assert_eq!(body["version"], "1.2.3");
}
