# syntax=mirror.gcr.io/docker/dockerfile:1

# One Dockerfile, seven images (build targets): controller, agent, proxy, node, lab, vm, guestagent.
# Each image carries only the code of its own domain, on a minimal base pinned by digest:
#   controller  /manager                                  distroless static, non-root, no shell
#   agent       /agent                                    distroless static, non-root, no shell
#   proxy       /proxy  (proxy-l7, proxy-wg)              distroless static, non-root, no shell
#   node        /node   (node-agent, node-state, install-cni, netconfig, cni-gate, checker), /probe (device readiness, lab checks) + Open vSwitch    alpine (root and a shell:
#               it drives OVS and pod networking on the host, and start-ovs.sh and the init scripts are shell)
#   lab         /lab    (vpn, gateway) + the iptables and nft binaries only                     built from scratch: no shell,
#               no package manager (root: the pods need NET_ADMIN, which Kubernetes gives only to root)
#   vm          /vm     (run, ready, ga) + QEMU, qemu-img, OVMF, ip and tc                     alpine, amd64 only (QEMU runs
#               with KVM on amd64 nodes), root: taps and tc need NET_ADMIN
#   guestagent  /guestagent (linux-amd64/guestagent, windows-amd64/guestagent.exe, the systemd unit, INSTALL.md)   scratch, amd64: only
#               files, for the authors of VM disk images; it is not run
# Multi-component binaries pick the component by first argument, or by the name they
# are started as (the host copy of cni-gate).
ARG ALPINE=mirror.gcr.io/library/alpine:3.24.2@sha256:294b683cb724975bec92580e1e685676bd4b50bda910ddb8c51d4cabeaec77e6
# The platform of the vm image: QEMU runs with KVM on amd64 nodes only.
ARG VM_PLATFORM=linux/amd64
ARG DISTROLESS=gcr.io/distroless/static:nonroot@sha256:e2e927ec666bae08560abb3c55d0659eceabb657f56b6782ab500a9fc7f555e3

# The Go stage always runs on the build host and cross-compiles, so multi-arch builds
# do not go through QEMU.
FROM --platform=$BUILDPLATFORM mirror.gcr.io/library/golang:1.27.5@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS builder
ARG TARGETOS=linux
ARG TARGETARCH
WORKDIR /workspace
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY cmd/ cmd/
COPY api/ api/
COPY clientset/ clientset/
COPY internal/ internal/
COPY pkg/ pkg/
ENV CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH}
# Build only the binary consumed by the selected runtime image. Shared module
# and Go caches remain build-only; no cache or toolchain enters a final image.
FROM builder AS build-controller
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go build -trimpath -ldflags="-s -w" -o /out/manager ./cmd/manager

FROM builder AS build-agent
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go build -trimpath -ldflags="-s -w" -o /out/agent ./cmd/agent

FROM builder AS build-proxy
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go build -trimpath -ldflags="-s -w" -o /out/proxy ./cmd/proxy

FROM builder AS build-node
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go build -trimpath -ldflags="-s -w" -o /out/node ./cmd/node && \
    go build -trimpath -ldflags="-s -w" -o /out/probe ./cmd/probe

FROM builder AS build-lab
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go build -trimpath -ldflags="-s -w" -o /out/lab ./cmd/lab

# The VM image is amd64 only, whatever the platform of the build.
FROM builder AS build-vm
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/vm ./cmd/vm

# The guest agent (cmd/guestagent) for both guest systems: the binaries are cross-compiled here, whatever the platform of the build.
FROM builder AS build-guestagent
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/guestagent/linux-amd64/guestagent ./cmd/guestagent && \
    GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/guestagent/windows-amd64/guestagent.exe ./cmd/guestagent && \
    cp cmd/guestagent/cybericebox-guestagent.service cmd/guestagent/INSTALL.md /out/guestagent/

# CNI plugins for the node image: only the ones the node-agent installs on the host. They run on
# the HOST, which is glibc, so they must be static: the alpine package builds them against musl
# (they fail there with "fork/exec ...: no such file or directory"). The upstream release is
# static; the tarball is verified against checksums kept HERE (not fetched from the same place as the tarball).
FROM ${ALPINE} AS cni
ARG TARGETARCH
ARG CNI_PLUGINS=v1.9.1
ARG CNI_SHA256_AMD64=b98f74a0f8522f0a83867178729c1aa70f2158f90c45a2ca8fa791db1c76b303
ARG CNI_SHA256_ARM64=56171987d3947707c3563db2f4001bccaf50fd63468611b9f3cbecb1375ee7ec
RUN set -eu; \
    base=https://github.com/containernetworking/plugins/releases/download/${CNI_PLUGINS}; \
    tgz=cni-plugins-linux-${TARGETARCH}-${CNI_PLUGINS}.tgz; \
    case "$TARGETARCH" in amd64) want=$CNI_SHA256_AMD64;; arm64) want=$CNI_SHA256_ARM64;; *) echo "no checksum for $TARGETARCH"; exit 1;; esac; \
    wget -q -O /tmp/$tgz $base/$tgz; \
    echo "$want  /tmp/$tgz" | sha256sum -c -; \
    mkdir -p /cni && tar -xzf /tmp/$tgz -C /cni ./bridge ./ptp ./loopback ./host-local ./portmap; \
    rm -f /tmp/$tgz
# The upstream binaries carry the symbol table and DWARF (about a third of their size); the Go runtime needs neither.
RUN apk add --no-cache binutils && strip --strip-unneeded /cni/*

FROM ${DISTROLESS} AS controller
COPY --from=build-controller /out/manager /manager
USER 65532:65532
ENTRYPOINT ["/manager"]

FROM ${DISTROLESS} AS agent
# The API contract of pkg/agent/client.ContractVersion; a test keeps the two equal.
LABEL com.cybericebox.laboratory.api-contract="3.8"
COPY --from=build-agent /out/agent /agent
USER 65532:65532
ENTRYPOINT ["/agent"]

# Faces the internet: nothing but the binary and the CA bundle.
FROM ${DISTROLESS} AS proxy
COPY --from=build-proxy /out/proxy /proxy
USER 65532:65532

# The VPN and gateway pods run /lab and, through it, the iptables binaries: nothing else. The root file system is built
# from the alpine packages of exactly those and copied onto an empty image, so there is no shell, no package manager and
# no busybox in the final image.
FROM ${ALPINE} AS lab-rootfs
RUN apk add --no-cache --root /rootfs --initdb --no-scripts --keys-dir /etc/apk/keys --repositories-file /etc/apk/repositories iptables ip6tables nftables && \
    rm -rf /rootfs/etc/apk /rootfs/lib/apk /rootfs/var /rootfs/sbin/apk /rootfs/usr/share/apk /rootfs/usr/share/man && \
    rm -rf /rootfs/bin /rootfs/etc/busybox-paths.d /rootfs/etc/network /rootfs/etc/udhcpc /rootfs/etc/logrotate.d /rootfs/etc/securetty /rootfs/usr/share/udhcpc && \
    rm -f /rootfs/usr/sbin/arptables* /rootfs/usr/sbin/ebtables* /rootfs/usr/sbin/*-apply /rootfs/usr/lib/xtables/libarpt_* /rootfs/usr/lib/xtables/libebt_*

FROM scratch AS lab
ENV PATH=/usr/sbin:/usr/bin:/sbin:/bin
COPY --from=lab-rootfs /rootfs/ /
COPY --from=build-lab /out/lab /lab

# nsenter needs only musl. Keep the other util-linux tools and their unrelated
# storage/terminal libraries out of the runtime, while copying the same binary.
FROM ${ALPINE} AS node-tools
RUN apk add --no-cache util-linux-misc

# Open vSwitch comes from the alpine package (kernel datapath). The node uses
# the full ip executable; the other iproute2 commands (tc, ss, ...) are unused.
FROM ${ALPINE} AS node
RUN apk add --no-cache openvswitch iproute2-minimal kmod bash && \
    rm -f /usr/bin/nsenter
# Remove Alpine's BusyBox symlink before COPY, which otherwise follows it.
COPY --from=node-tools /usr/bin/nsenter /usr/bin/nsenter
COPY --from=cni /cni/ /usr/libexec/cni/
COPY --chmod=0755 scripts/start-ovs.sh /node-agent/bin/start-ovs.sh
COPY --from=build-node /out/node /node
# The readiness probe of the device pods: an init container copies it into the pod (the device image may have no shell).
COPY --from=build-node /out/probe /probe

# The launcher of a full virtual machine (the vm device profile): one pod, one QEMU. The disk is not in this image: it comes in the
# device's own image, mounted at /disk. The packages are exactly what /vm run starts: QEMU (x86_64 only), qemu-img (the overlay),
# OVMF (uefi guests), ip and tc (the taps) and genisoimage (the cloud-init seed disk of every launch). The paths of the firmware files
# are the constants of internal/vm; the check below fails the build when a package moves them or leaves out a tool.
FROM --platform=${VM_PLATFORM} ${ALPINE} AS vm
RUN apk add --no-cache qemu-system-x86_64 qemu-img ovmf iproute2 cdrkit && \
    test -f /usr/share/OVMF/OVMF_CODE.fd && test -f /usr/share/OVMF/OVMF_VARS.fd && qemu-img --version >/dev/null && genisoimage --version >/dev/null
COPY --from=build-vm /out/vm /vm
ENTRYPOINT ["/vm"]
CMD ["run"]

# The guest agent for the authors of VM disk images: a carrier of files, never run as a container (no entrypoint, no shell). A disk image
# build copies from it (COPY --from=cybericebox/laboratory-guestagent:<tag> /guestagent/ ...); /guestagent/INSTALL.md says how.
FROM --platform=${VM_PLATFORM} scratch AS guestagent
COPY --from=build-guestagent /out/guestagent/ /guestagent/
