# One Debian server running sshd, postfix, dovecot, named, vsftpd, cron and rsyslog.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ENV DEBIAN_FRONTEND=noninteractive
# Debian's package versions move with its security updates, so the run records them.
# hadolint ignore=DL3008
RUN printf 'postfix postfix/main_mailer_type select Internet Site\npostfix postfix/mailname string mail.example.com\n' \
      | debconf-set-selections \
 && apt-get update \
 && apt-get install -y --no-install-recommends \
      rsyslog openssh-server postfix dovecot-imapd dovecot-pop3d bind9 vsftpd \
      sudo cron libpam-modules procps iproute2 \
 && rm -rf /var/lib/apt/lists/*

RUN for u in alice bob carol; do useradd -m -s /bin/bash "$u"; done \
 && printf 'alice:Wonderland-2026\nbob:Builder-2026\ncarol:Gardener-2026\n' | chpasswd \
 && ssh-keygen -A \
 && mkdir -p /run/sshd /var/log/own /var/spool/rsyslog /var/run/vsftpd/empty /var/cache/bind

COPY server/ /

RUN chmod 0440 /etc/sudoers.d/alice \
 && chmod 0644 /etc/cron.d/own \
 && chmod -R go-w /etc/postfix /etc/dovecot /etc/bind /etc/ssh \
 && chmod 0755 /usr/local/bin/server-start \
 && postconf -F '*/*/chroot = n' \
 && newaliases \
 && doveconf -n > /dev/null \
 && named-checkconf \
 && postfix check

# sshd, postfix, dovecot and named start as root and drop privileges themselves.
# nosemgrep: dockerfile.security.missing-user.missing-user
CMD ["/usr/local/bin/server-start"]
