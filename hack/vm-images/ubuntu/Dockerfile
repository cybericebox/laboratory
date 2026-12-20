# syntax=mirror.gcr.io/docker/dockerfile:1

# The disk image of an Ubuntu 24.04 server guest for the vm profile: the Ubuntu cloud image, with the Cyber ICE Box guest agent installed as a
# systemd service and cloud-init limited to the NoCloud seed the launcher makes (internal/vm/guestcfg.go). It needs no KVM: libguestfs falls back to
# software emulation, so the build runs on any builder (a CI runner, a cluster job), a few minutes slower. Run it from the repository root (the build
# context is this directory):
#   docker buildx build --platform linux/amd64 --build-arg GUESTAGENT_IMAGE=cybericebox/laboratory-guestagent:<tag> \
#     -t <registry>/<name>:<tag> hack/vm-images/ubuntu
# The result is the image of hack/vm-images/Dockerfile.disk: disk.qcow2 and top at the root of the image (the launcher reads them as /disk/disk.qcow2 and /disk/top).
ARG GUESTAGENT_IMAGE
ARG UBUNTU=mirror.gcr.io/library/ubuntu:24.04@sha256:b70dd3c4c01054b2d52f59986b17a9b070612a0a8eee1bc8a8dde885bd120e18

FROM --platform=linux/amd64 ${GUESTAGENT_IMAGE} AS guestagent

FROM --platform=linux/amd64 ${UBUNTU} AS build
# The release of the cloud image and its checksum (the SHA256SUMS of that release); a new release is a change of these two lines.
ARG UBUNTU_RELEASE=release-20261213
ARG UBUNTU_SHA256=ce8aacfc51dca2628edf87901336f21d0443bb9961d8523e727f33d76c2c77e2
# libguestfs needs a kernel it can read in /boot for its appliance.
RUN apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates curl libguestfs-tools qemu-utils linux-image-generic && \
    chmod 0644 /boot/vmlinuz-* && rm -rf /var/lib/apt/lists/*
WORKDIR /work
RUN curl -fsSL -o base.img "https://cloud-images.ubuntu.com/releases/noble/${UBUNTU_RELEASE}/ubuntu-24.04-server-cloudimg-amd64.img" && \
    echo "${UBUNTU_SHA256}  base.img" | sha256sum -c -
COPY --from=guestagent /guestagent/linux-amd64/guestagent /guestagent/cybericebox-guestagent.service /guestagent/
COPY cybericebox.cfg upstream-resolv.sh /guestagent/
ENV LIBGUESTFS_BACKEND=direct
# The cloud image's /etc/resolv.conf is a link to the systemd-resolved stub (127.0.0.53), which does not run inside virt-customize, so the package
# install could not resolve the archive. For the install only, resolv.conf holds the upstream resolvers of the machine that builds (the build
# container's own, which Docker gives real ones; upstream-resolv.sh keeps out loopback stubs and adds a public fallback), and the original link is put
# back after it, so the image keeps its own resolv.conf.
RUN sh /guestagent/upstream-resolv.sh > /work/resolv.conf && cat /work/resolv.conf && \
    virt-customize -a base.img \
      --copy-in /guestagent/guestagent:/usr/local/sbin \
      --chmod 0755:/usr/local/sbin/guestagent \
      --copy-in /guestagent/cybericebox-guestagent.service:/etc/systemd/system \
      --copy-in /guestagent/cybericebox.cfg:/etc/cloud/cloud.cfg.d \
      --run-command 'rm -f /etc/resolv.conf' \
      --upload /work/resolv.conf:/etc/resolv.conf \
      --install spice-vdagent \
      --run-command 'ln -sf ../run/systemd/resolve/stub-resolv.conf /etc/resolv.conf' \
      --run-command 'systemctl enable cybericebox-guestagent.service' \
      --run-command 'cloud-init clean --logs --seed' \
      --truncate /etc/machine-id && \
    mkdir /out && qemu-img convert -c -O qcow2 base.img /out/disk.qcow2 && \
    printf 'disk.qcow2\n' > /out/top && \
    qemu-img check /out/disk.qcow2

FROM scratch
COPY --from=build /out/ /
