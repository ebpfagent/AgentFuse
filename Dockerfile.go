# Build from the repository root. The default matches the GitLab Go jobs.
ARG GO_IMAGE=golang:1.26-bookworm@sha256:d82c8c8dab5c865232fec0667bc1d1e7796800739ec1cac0c9ba88dd744adeb0
FROM ${GO_IMAGE}
ENV HOME=/tmp/go-user GOPATH=/tmp/go-user/go GOTOOLCHAIN=local GOWORK=off
WORKDIR /workspace
RUN mkdir -p /tmp/go-user && chown 10001:10001 /tmp/go-user /workspace
USER 10001:10001

COPY --chown=10001:10001 Makefile ./
COPY --chown=10001:10001 scripts/ ./scripts/
COPY --chown=10001:10001 ebpfagent-go/go.mod ebpfagent-go/go.sum ./ebpfagent-go/
COPY --chown=10001:10001 ebpfagent-go/config/ ./ebpfagent-go/config/
ARG GOPROXY
RUN make go-setup

COPY --chown=10001:10001 ebpfagent-go/ ./ebpfagent-go/
RUN make go-smoke
CMD ["make", "go-check"]
