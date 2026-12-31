.PHONY: build test test-go test-ts test-py test-bench bench-cpu demo demo-live verify clean

build:
	mkdir -p bin
	go build -o bin/taintguardd ./cmd/taintguardd
	go build -o bin/taintguard ./cmd/taintguard

test-go:
	go vet ./...
	go test -race -v ./...

test-ts:
	cd sdk/ts && npm run typecheck && npm test

test-py: build
	python3 -m unittest discover -s sdk/py/tests/locked -p 'test_*.py' -v

test-bench: build
	python3 -m unittest discover -s benchmarks -p 'locked_*_test.py' -v

bench-cpu: build
	python3 benchmarks/run_benchmark.py --mode cpu --n 240

test: test-go test-ts test-py test-bench

demo: build
	cd demo && npm run demo

demo-live: build
	cd demo && npm run demo -- --live

verify:
	./bin/taintguard verify demo/out/receipts.jsonl --pubkey demo/out/issuer.pub

clean:
	rm -rf bin demo/out benchmarks/out
