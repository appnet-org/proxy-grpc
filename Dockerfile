# Set Go image
FROM golang:1.24.0-bullseye AS builder

ENV CGO_ENABLED=0
ENV GO111MODULE=on

# Create workspace
WORKDIR /app

# Copy go mod files
COPY proxy-grpc/go.mod proxy-grpc/go.sum ./

# Copy source code
COPY proxy-grpc/element/ ./element/
COPY proxy-grpc/main.go ./

# Build the binary
RUN go build -o proxy main.go

# Final image
FROM ubuntu:22.04

WORKDIR /app
COPY --from=builder /app/proxy /app/proxy

RUN chmod +x /app/proxy