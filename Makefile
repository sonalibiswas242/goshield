BINARY     := goshield
CMD        := ./cmd/goshield
BUILD_DIR  := bin
CONFIG     := configs/goshield.yaml

.PHONY: all build run test lint certs clean

all: build

## build: compile the GoShield binary
build:
	@mkdir -p $(BUILD_DIR)
	go build -o $(BUILD_DIR)/$(BINARY) $(CMD)
	@echo "Built $(BUILD_DIR)/$(BINARY)"

## run: build and start GoShield with the default config
run: build certs
	./$(BUILD_DIR)/$(BINARY) -config $(CONFIG)

## test: run all unit tests with race detector
test:
	go test -race -v ./...

## lint: run golangci-lint (install: brew install golangci-lint)
lint:
	golangci-lint run ./...

## certs: generate a self-signed TLS certificate for local development
certs:
	@bash scripts/gen-certs.sh

## clean: remove build artifacts
clean:
	rm -rf $(BUILD_DIR) certs/server.*

## deps: download and tidy Go module dependencies
deps:
	go mod tidy
	go mod download
