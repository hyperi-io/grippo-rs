# The traffic source: ssh, curl, dig, nc and the script that drives them.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

ENV DEBIAN_FRONTEND=noninteractive
# Debian's package versions move with its security updates.
# hadolint ignore=DL3008
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      openssh-client sshpass curl bind9-dnsutils netcat-openbsd python3 iproute2 \
 && rm -rf /var/lib/apt/lists/*

COPY traffic.py /traffic.py
