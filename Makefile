VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X github.com/BreaktroughF1/peerward/internal/cli.Version=$(VERSION)

.PHONY: build test race lint fuzz vectors cover clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o peerward ./cmd/peerward

test:
	go test ./...

race:
	go test -race ./...

lint:
	golangci-lint run ./...

fuzz:
	go test ./internal/jcs -run '^$$' -fuzz FuzzTransformIdempotent -fuzztime 60s

vectors:
	go test ./internal/card -run Vectors -update

cover:
	go test -coverpkg=./internal/... -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out | tail -1

clean:
	rm -rf peerward dist coverage.out
