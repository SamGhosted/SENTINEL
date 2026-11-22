# GHOST container image (docs/ghost/DEPLOIEMENT.md §12).
#
# Build from the ghost/ directory:
#   docker build -f deploy/Dockerfile -t ghost:dev .
# Run one client instance:
#   docker run -d --name ghost-acme \
#     --cap-drop ALL --cap-add SYS_ADMIN --cap-add NET_ADMIN --cap-add SYS_CHROOT \
#     --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
#     --env-file /etc/ghost/acme.env \
#     -v ghost-acme:/var/lib/ghost -v ghost-acme-anchors:/var/lib/ghost-anchors \
#     ghost:dev
#
# Why root with three capabilities: the engine isolation creates network,
# PID, mount, IPC and UTS namespaces and a chroot for each engine run
# (ISOLATION.md); Docker grants added capabilities to root only. Every other
# capability is dropped, and the engines' own seccomp filter still applies
# inside the child. Prefer Docker's user-namespace remapping (userns-remap)
# so that this root is not the host's root. "ghostd selfcheck" refuses to
# start the daemon if the isolation does not work in the container.

FROM golang:1.26.11-bookworm AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-trimpath
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY . .
RUN go vet ./... \
 && go build -ldflags="-s -w" -o /out/ghostd ./cmd/ghostd \
 && go build -ldflags="-s -w" -o /out/ghost-verify ./cmd/ghost-verify

# A minimal Debian: the isolation probe needs /bin/true, CA certificates are
# needed by the notifications and connectors.
FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && install -d -m 0700 /var/lib/ghost /var/lib/ghost-anchors
COPY --from=build /out/ghostd /out/ghost-verify /usr/local/bin/
COPY deploy/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
VOLUME ["/var/lib/ghost", "/var/lib/ghost-anchors"]
ENV GHOST_DATA_DIR=/var/lib/ghost
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["serve", "-data", "/var/lib/ghost", "-sock", "/var/lib/ghost/ghost.sock", "-anchors", "/var/lib/ghost-anchors/anchors.jsonl"]
