# syntax=docker/dockerfile:1.7
FROM golang:1.26.11 AS builder
ARG TARGETARCH=amd64
WORKDIR /src
COPY . .
COPY --from=kvs . /kvs
COPY --from=monofs . /monofs

# v1.0.1 fixes otelc pinning the pre-rename module path (see monofs/Dockerfile).
ARG OTELC_VERSION=v1.2.0
RUN GOBIN=/usr/local/bin go install go.opentelemetry.io/otelc/tool/cmd/otelc@${OTELC_VERSION}
RUN CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} otelc go build -o /out/lb-proxy ./cmd/proxy
RUN CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} otelc go build -o /out/lb-edge ./cmd/edge
RUN CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} otelc go build -o /out/lb-k8s-agent ./cmd/k8s-agent
RUN CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} otelc go build -o /out/lbctl ./cmd/lbctl

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/lb-proxy /usr/local/bin/lb-proxy
COPY --from=builder /out/lb-edge /usr/local/bin/lb-edge
COPY --from=builder /out/lb-k8s-agent /usr/local/bin/lb-k8s-agent
COPY --from=builder /out/lbctl /usr/local/bin/lbctl
ENTRYPOINT ["/usr/local/bin/lb-edge"]
