GO := $(HOME)/.local/opt/go-amd64/bin/go

.PHONY: build run test tidy

build:
	$(GO) build -o bin/unientry ./cmd/unientry

run: build
	./bin/unientry

test:
	$(GO) test ./...

tidy:
	$(GO) mod tidy
