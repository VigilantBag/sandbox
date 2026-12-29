# Internet-only wrapper around the unmodified librechat-code worker image
# (built from packages/code/Dockerfile at the pinned commit).
ARG BASE=librechat-code-worker:c854ab5
FROM ${BASE}
USER root
RUN apk add --no-cache iptables ip6tables nftables setpriv jq git curl python3 py3-pip
# Command-line tools mirrored from the host so sandboxed commands have the same everyday kit.
# They live in the read-only image; sandboxed commands can run but not modify them.
RUN apk add --no-cache \
      ffmpeg sox lame yt-dlp \
      poppler-utils ghostscript pandoc-cli typst fontconfig font-dejavu \
      zip unzip 7zip xz zstd bzip2 tar \
      build-base cmake perl \
      sqlite rsync wget tree file bc less vim nano htop lsof strace bind-tools \
      git-lfs github-cli openssh-client openssl ca-certificates \
      coreutils findutils grep sed gawk diffutils patch util-linux procps
COPY entrypoint.sh /usr/local/bin/internet-only-entrypoint
RUN chmod 0755 /usr/local/bin/internet-only-entrypoint
# Starts as root only to install the firewall; it then drops to librechat-code with
# no capabilities (bounding set cleared, no_new_privs) before the worker runs.
ENTRYPOINT ["/usr/local/bin/internet-only-entrypoint"]
