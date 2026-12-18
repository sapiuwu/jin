# Declare ARG BEFORE any FROM that uses it
ARG BASE_IMAGE=alpine:latest

# Build stage
FROM golang:1.25-alpine AS builder

# Version injected into the binary (from .env via build.sh / --build-arg).
ARG VERSION=dev

WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -a \
    -ldflags "-extldflags \"-static\" -X github.com/aliftech/jin/internal/version.Version=${VERSION}" \
    -o jin ./cmd/

# Final stage — uses the ARG declared at top
FROM ${BASE_IMAGE}

# Install ca-certificates and tzdata
RUN if command -v apt-get >/dev/null 2>&1; then \
    if [ -f /etc/apt/sources.list ]; then \
      codename="$(. /etc/os-release && echo "$VERSION_CODENAME")"; \
      if [ "$codename" = "bullseye" ]; then \
        printf 'deb http://archive.debian.org/debian bullseye main\n' > /etc/apt/sources.list; \
        printf 'deb http://archive.debian.org/debian-security bullseye-security main\n' >> /etc/apt/sources.list; \
        echo 'Acquire::Check-Valid-Until "false";' > /etc/apt/apt.conf.d/99no-check-valid-until; \
      fi; \
    fi; \
    apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates tzdata && \
    rm -rf /var/lib/apt/lists/*; \
    elif command -v apk >/dev/null 2>&1; then \
    apk add --no-cache ca-certificates tzdata; \
    fi

# # Create non-root user
# RUN if command -v adduser >/dev/null 2>&1; then \
#     adduser -D -s /bin/sh jinuser; \
#     elif command -v useradd >/dev/null 2>&1; then \
#     useradd -m -s /bin/sh jinuser; \
#     fi

# Copy binary
COPY --from=builder /app/jin /usr/local/bin/jin

# USER jinuser
ENTRYPOINT ["jin"]
# Empty CMD so `docker run -it jin` enters the interactive REPL instead of
# printing --help and exiting. Pass a command (e.g. `ports -t example.com`)
# for one-shot use.
CMD []