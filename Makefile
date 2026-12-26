.PHONY: test vet build check-json run-shadow run-enforce clean

test:
	go -C gateway test -race -v ./...

vet:
	go -C gateway vet ./...

build:
	mkdir -p bin
	go -C gateway build -o ../bin/gateway .

check-json:
	python3 -m json.tool spec/lineage-policy.v0.1.json > /dev/null
	python3 -m json.tool examples/policy.shadow.json > /dev/null
	python3 -m json.tool examples/policy.enforce.json > /dev/null

run-shadow: build
	GATEWAY_POLICY_PATH=examples/policy.shadow.json GATEWAY_LISTEN_ADDR=127.0.0.1:8080 ./bin/gateway

run-enforce: build
	GATEWAY_POLICY_PATH=examples/policy.enforce.json GATEWAY_LISTEN_ADDR=127.0.0.1:8080 ./bin/gateway

clean:
	rm -rf bin gateway/gateway