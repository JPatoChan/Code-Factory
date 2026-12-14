FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/orchestrator ./cmd/orchestrator

FROM alpine:3.20
RUN apk add --no-cache \
    git \
    curl \
    bash \
    python3 \
    py3-pip

# Install Semgrep with --break-system-packages to bypass PEP 668
RUN python3 -m pip install --no-cache-dir --break-system-packages semgrep

# Install Trivy
RUN curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin

# Install Gitleaks binary (release assets are tarballs)
RUN curl -sfL https://github.com/gitleaks/gitleaks/releases/download/v8.21.2/gitleaks_8.21.2_linux_x64.tar.gz \
    | tar -xz -C /usr/local/bin gitleaks && \
    chmod +x /usr/local/bin/gitleaks

RUN adduser -D -u 10001 app

# Copy test repository (for integration testing)
# COPY security/scanners/test-repo /test-repo

USER app
COPY --from=build /out/orchestrator /usr/local/bin/orchestrator
EXPOSE 8080
ENTRYPOINT ["orchestrator"]
