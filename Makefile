.PHONY: all test test-race lint bench clean tidy

all: tidy lint test

tidy:
	go mod tidy

test:
	go test ./... -v -count=1

test-race:
	go test ./... -race -v -count=1

lint:
	golangci-lint run ./...

bench:
	go test ./... -bench . -benchmem -run=^$

cover:
	go test ./... -coverprofile=coverage.out
	go tool cover -html=coverage.out -o coverage.html

clean:
	rm -f coverage.out coverage.html
	go clean -testcache

fmt:
	gofmt -s -w .
	goimports -w -local github.com/Keksclan/goGuardian .

vet:
	go vet ./...

build:
	go build ./...
