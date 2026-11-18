VERSION = $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS = -ldflags "-X main.version=$(VERSION)"
OSARCH = $(shell go env GOHOSTOS)-$(shell go env GOHOSTARCH)

# fleetcore: one binary, a whole Apple MDM (see docs/fleetcore.md).
#   make fleetcore                 build for this machine into bin/fleetcore
#   make fleetcore-linux-amd64     cross-compile (any GOOS-GOARCH)
#   make image                     container image from the host-built Linux binary (no go mod download inside Docker)
#   make tenant-up / tenant-down   one dedicated tenant stack: mongo + fleetcore (see docs/tenant-stack.md)
#   make test                      unit tests (set MONGO_TEST_URI and PG_TEST_URL to run the database suites)

fleetcore: bin/fleetcore

bin/fleetcore: $(shell find . -name '*.go' -not -path './.git/*') go.mod go.sum
	@mkdir -p bin
	go build $(LDFLAGS) -o bin/fleetcore ./cmd/fleetcore

fleetcore-%:
	@mkdir -p bin
	GOOS=$(word 1,$(subst -, ,$*)) GOARCH=$(word 2,$(subst -, ,$*)) CGO_ENABLED=0 go build -trimpath $(LDFLAGS) -o bin/fleetcore-$* ./cmd/fleetcore

# The image is built from a binary compiled on the host, so the build does not depend on the container reaching the Go module proxy.
IMAGE ?= fleetcore:$(VERSION)
GOARCH_IMAGE ?= $(shell go env GOARCH)
image:
	@mkdir -p bin
	GOOS=linux GOARCH=$(GOARCH_IMAGE) CGO_ENABLED=0 go build -trimpath $(LDFLAGS) -o bin/fleetcore-linux ./cmd/fleetcore
	docker build -f Dockerfile.fleetcore -t $(IMAGE) .

# A tenant stack: its own MongoDB and fleetcore. TENANT_ENV names the env file (see deploy/fleetcore/tenant.env.example).
TENANT ?= dev
TENANT_ENV ?= deploy/fleetcore/tenant.env
tenant-up:
	docker compose -p fleetcore-$(TENANT) --env-file $(TENANT_ENV) -f deploy/fleetcore/compose.tenant.yaml up -d --build
tenant-down:
	docker compose -p fleetcore-$(TENANT) --env-file $(TENANT_ENV) -f deploy/fleetcore/compose.tenant.yaml down

test:
	go build ./... && go vet ./... && go test ./...

clean:
	rm -rf bin

.PHONY: fleetcore image tenant-up tenant-down test clean
