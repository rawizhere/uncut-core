.PHONY: check fmt

fmt:
	gofmt -w ./cmd ./internal

check:
	@unformatted=$$(gofmt -l ./cmd ./internal); \
	if [ -n "$$unformatted" ]; then echo "Unformatted files:"; echo "$$unformatted"; exit 1; fi
	go mod tidy -diff
	go build ./...
	go vet ./...
	golangci-lint run ./...
	go test ./...
	sh -n deployments/*.sh
