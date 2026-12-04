# syntax=docker/dockerfile:1
# Build context: the workspace root (needs proto/ and crates/).

FROM rust:1-bookworm AS builder

# fc-api's build script compiles proto/fleetcore/v1/fleetcore.proto with protoc. The well-known types
# (google/protobuf/timestamp.proto and the rest) come from libprotobuf-dev, not from protobuf-compiler.
RUN apt-get update \
 && apt-get install -y --no-install-recommends protobuf-compiler libprotobuf-dev \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY . .

# The build context has no .git (see .dockerignore), so the build's identity comes in as arguments:
#   docker build --build-arg FLEETCORE_BUILD_COMMIT=$(git rev-parse --short HEAD) \
#                --build-arg FLEETCORE_BUILD_TIME=$(date -u +%Y-%m-%dT%H:%M:%SZ) .
# Left out, the binary reports "unknown" for the commit and the time of the build for the time.
ARG FLEETCORE_BUILD_COMMIT=unknown
ARG FLEETCORE_BUILD_TIME=
ENV FLEETCORE_BUILD_COMMIT=$FLEETCORE_BUILD_COMMIT FLEETCORE_BUILD_TIME=$FLEETCORE_BUILD_TIME

# The registry and target directory live in BuildKit cache mounts, so they are not part of the image.
# The binary is copied out of the target cache in the same step, into /out, which is in the image layer.
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/src/target,sharing=locked \
    cargo build --release --locked -p fleetcore \
 && mkdir -p /out \
 && cp target/release/fleetcore /out/fleetcore

FROM debian:bookworm-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --system --gid 10001 fleetcore \
 && useradd --system --uid 10001 --gid fleetcore --no-create-home --shell /usr/sbin/nologin fleetcore

COPY --from=builder /out/fleetcore /usr/local/bin/fleetcore

USER fleetcore
EXPOSE 9000
ENTRYPOINT ["fleetcore"]
CMD ["serve"]
