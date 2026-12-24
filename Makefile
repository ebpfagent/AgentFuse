# Language-specific targets can be composed later without changing the Go CLI.
.DEFAULT_GOAL := go-build
.PHONY: go-setup go-doctor go-build go-test go-test-report go-vet go-race go-check go-smoke

export GOWORK := off
export GOTOOLCHAIN := local
GO_TEST_FLAGS := -mod=readonly -count=1
GOTESTSUM_VERSION := v1.12.3

go-setup:
	./scripts/setup-go.sh

go-doctor:
	./scripts/doctor.sh go

go-build:
	./scripts/build-go.sh

go-test:
	cd ebpfagent-go && go test $(GO_TEST_FLAGS) ./...

go-test-report:
	cd ebpfagent-go && GOBIN="$(CURDIR)/.ci-bin" go install gotest.tools/gotestsum@$(GOTESTSUM_VERSION)
	cd ebpfagent-go && "$(CURDIR)/.ci-bin/gotestsum" --format standard-verbose --junitfile "$(CURDIR)/go-tests.xml" -- $(GO_TEST_FLAGS) ./...

go-vet:
	cd ebpfagent-go && go vet -mod=readonly ./...

go-race:
	cd ebpfagent-go && CGO_ENABLED=1 go test $(GO_TEST_FLAGS) -race ./...

go-smoke: go-build
	cd ebpfagent-go && ../build/go/ebpfagent wallet validate -config config/wallet.example.yml
	cd ebpfagent-go && ../build/go/ebpfagent </dev/null

go-check: go-doctor go-smoke go-test go-vet go-race
