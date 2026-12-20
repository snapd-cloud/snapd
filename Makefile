.PHONY: build test coverage verify-presets docker clean

VERSION ?= dev
LDFLAGS := -s -w -X github.com/snapd-cloud/snapd/internal/cli.Version=$(VERSION)

build:
	mkdir -p bin
	go build -trimpath -ldflags="$(LDFLAGS)" -o bin/snapd-cli ./cmd/snapd-cli

test:
	go test -race -v ./...

coverage:
	go test -race -coverprofile=coverage.out -covermode=atomic ./...
	go tool cover -func=coverage.out

verify-presets:
	go run ./cmd/snapd-cli preset verify --dir presets/banks

docker:
	docker build --build-arg VERSION=$(VERSION) -t snapd:$(VERSION) .

clean:
	rm -rf bin coverage.out coverage.html
