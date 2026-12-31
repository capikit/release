.PHONY: build test cover check

build: ## every package and command compiles
	go build ./...

test:
	go test ./...

# The total may not fall below .coverage-baseline.
cover:
	go test -coverpkg=./... -coverprofile=cover.out ./...
	go run github.com/capikit/checks/cmd/covercheck@v0.1.0 -profile cover.out

# What has to pass before a change is delivered.
check: test
	test -z "$$(gofmt -l . | tee /dev/stderr)"
	go vet ./...
	go run github.com/capikit/checks/cmd/check-private@v0.1.0 all HEAD
