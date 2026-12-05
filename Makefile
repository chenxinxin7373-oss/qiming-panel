.PHONY: build run test vet clean docker web web-build

GO ?= $(HOME)/workspace/.tools/go/bin/go
# If Go is on PATH, `make GO=go ...` works too.
CGO_ENABLED ?= 1
GOFLAGS ?= -mod=mod

# Build the web UI first so Go embed picks up the real bundle.
# 先构建前端，Go embed 才能嵌进真实产物。
build: web-build
	CGO_ENABLED=$(CGO_ENABLED) $(GO) build $(GOFLAGS) -o bin/qiming ./cmd/master
	CGO_ENABLED=$(CGO_ENABLED) $(GO) build $(GOFLAGS) -o bin/qiming-agent ./cmd/agent

# Go-only build (uses the placeholder web/dist/index.html when the UI has not been built).
# 只编 Go（前端未构建时用 web/dist/index.html 占位）。
build-go:
	CGO_ENABLED=$(CGO_ENABLED) $(GO) build $(GOFLAGS) -o bin/qiming ./cmd/master
	CGO_ENABLED=$(CGO_ENABLED) $(GO) build $(GOFLAGS) -o bin/qiming-agent ./cmd/agent

run: build-go
	./bin/qiming -addr :12889 -data-dir ./data

test:
	CGO_ENABLED=$(CGO_ENABLED) $(GO) test ./...

vet:
	CGO_ENABLED=$(CGO_ENABLED) $(GO) vet ./...

fmt:
	$(GO) fmt ./...

# Frontend: requires Node 20+ and npm. Produces web/dist/.
web: web-build

web-build:
	cd web && npm install && npm run build

docker:
	docker build -t qiming-panel:latest .

clean:
	rm -rf bin/ data/
	# Keep the embed placeholder so `go build ./...` still works without a web build.
	@mkdir -p web/dist
