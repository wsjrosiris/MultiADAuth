FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    samba \
    samba-ad-provision \
    samba-dsdb-modules \
    samba-vfs-modules \
    smbclient \
    winbind \
    krb5-user \
    krb5-config \
    ldb-tools \
    dnsutils \
    curl \
    python3 \
    python3-gssapi \
    && rm -rf /var/lib/apt/lists/*

COPY entrypoint.sh /entrypoint.sh
COPY http_spnego_server.py /http_spnego_server.py
RUN sed -i 's/\r$//' /entrypoint.sh /http_spnego_server.py && chmod +x /entrypoint.sh /http_spnego_server.py

EXPOSE 53 53/udp 80 88 88/udp 135 139 389 389/udp 445 464 464/udp 636 3268 3269

ENTRYPOINT ["/entrypoint.sh"]
