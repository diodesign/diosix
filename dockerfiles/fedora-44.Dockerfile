# Fedora 44 build and test environment for Diosix (DSX-064 / DSX-105).
ARG BASE_IMAGE=registry.fedoraproject.org/fedora:44@sha256:116539b3da049c991be3234558f527e52ec590d76e9a2335b46f6b0303b9b935
FROM ${BASE_IMAGE}

# Install compilers, Linux kernel and Buildroot host packages, disk-image
# utilities, QEMU (>= 10.0), fakeroot, and integration test dependencies.
RUN dnf update -y && dnf install -y \
    @development-tools \
    bc \
    bison \
    ca-certificates \
    cbmc \
    cmake \
    cpio \
    curl \
    dosfstools \
    e2fsprogs \
    elfutils-libelf-devel \
    fakeroot \
    file \
    findutils \
    flex \
    gawk \
    gcc-c++ \
    git \
    llvm \
    mtools \
    ninja-build \
    openssh-clients \
    openssl-devel \
    perl-English \
    perl-ExtUtils-MakeMaker \
    perl-FindBin \
    perl-IPC-Cmd \
    perl-Thread-Queue \
    perl-open \
    procps-ng \
    python3 \
    python3-cryptography \
    python3-passlib \
    python3-pexpect \
    qemu-system-riscv \
    rsync \
    shadow-utils \
    uboot-tools \
    unzip \
    util-linux \
    wget \
    which \
    xz \
    && dnf clean all \
    && qemu-system-riscv64 --version \
    && CBMC_VER="$(cbmc --version | awk '{print $1}')" \
    && python3 -c 'import sys; v=tuple(int(x) for x in sys.argv[1].split(".")[:3]); assert v >= (6, 8, 0), f"CBMC {v} < 6.8.0"' "$CBMC_VER" \
    && command -v goto-cc >/dev/null \
    && python3 -c "import pexpect, cryptography" \
    && (command -v llvm-objdump >/dev/null || command -v riscv64-linux-gnu-objdump >/dev/null) \
    && for cmd in sfdisk mkfs.vfat mcopy mmd mke2fs mkimage ssh-keygen fakeroot; \
       do command -v "$cmd" >/dev/null; done

# Install pinned Zig 0.17.0 with SHA-256 verification.
ARG ZIG_VERSION=0.17.0
RUN case "$(uname -m)" in \
      x86_64) \
        ZIG_ARCH="x86_64"; \
        SHA="1cbe9df9f27e6b78d14ccbca43b6703a404ef79ef1c463de901d7f088d4e2026" \
        ;; \
      aarch64) \
        ZIG_ARCH="aarch64"; \
        SHA="9e8d11661d4ae3bd57702a3832781e23ad151dde5798e16a5ccd503f65234ff8" \
        ;; \
      riscv64) \
        ZIG_ARCH="riscv64"; \
        SHA="18ff032ac6cecf746a84259f6463264f13160ff88bc3b80722ce06f9479b82ed" \
        ;; \
      *) \
        echo "Unsupported host architecture: $(uname -m)" >&2; \
        exit 1 \
        ;; \
    esac \
    && ZIG_TAR="zig-${ZIG_ARCH}-linux-${ZIG_VERSION}.tar.xz" \
    && ZIG_URL="https://ziglang.org/download/${ZIG_VERSION}/${ZIG_TAR}" \
    && curl -fsSL "$ZIG_URL" -o zig.tar.xz \
    && echo "${SHA}  zig.tar.xz" | sha256sum -c - \
    && tar -xf zig.tar.xz -C /opt \
    && ZIG_DIR=$(tar -tf zig.tar.xz | head -1 | cut -f1 -d"/") \
    && ln -s "/opt/${ZIG_DIR}/zig" /usr/local/bin/zig \
    && rm zig.tar.xz \
    && zig version

# Create dedicated non-root builder user (DSX-105: never build as root).
RUN groupadd --gid 1001 builder \
    && useradd --uid 1001 --gid 1001 --create-home --shell /bin/bash builder \
    && mkdir -p /diosix /diosix/zig-out /diosix/.zig-cache /opt/zig-pkgs \
    && chown -R builder:builder /diosix /opt/zig-pkgs

# Pre-fetch pinned ziguard package as non-root builder for offline builds.
ARG ZIGUARD_URL="https://github.com/diodesign/ziguard/archive/refs/tags/v26.2.0.tar.gz"
ARG ZIGUARD_HASH="ziguard-26.2.0-ZFspIYHqCADQml80CL_hEVVvotqs4ZykA2wj5OkaBRns"
USER builder
RUN curl -fsSL "$ZIGUARD_URL" -o /tmp/ziguard.tar.gz \
    && ACTUAL_HASH="$(zig fetch /tmp/ziguard.tar.gz)" \
    && test "$ACTUAL_HASH" = "$ZIGUARD_HASH" \
    && mkdir -p "/opt/zig-pkgs/${ZIGUARD_HASH}" \
    && tar -xzf /tmp/ziguard.tar.gz --strip-components=1 \
        -C "/opt/zig-pkgs/${ZIGUARD_HASH}" \
    && test -f "/opt/zig-pkgs/${ZIGUARD_HASH}/build.zig" \
    && rm -f /tmp/ziguard.tar.gz

WORKDIR /diosix
COPY --chown=builder:builder . .

# Default command builds the default QEMU target system.
CMD ["./scripts/build.sh"]
