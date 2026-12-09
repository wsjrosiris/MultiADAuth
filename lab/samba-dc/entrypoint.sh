#!/usr/bin/env bash
set -euo pipefail

AD_REALM="${AD_REALM:-CORP-B.LOCAL}"
AD_DOMAIN="${AD_DOMAIN:-CORPB}"
AD_DNS_DOMAIN="${AD_DNS_DOMAIN:-corp-b.local}"
AD_ADMIN_PASS="${AD_ADMIN_PASS:-AdminPass2026!}"
AD_TEST_USER="${AD_TEST_USER:-max}"
AD_TEST_PASS="${AD_TEST_PASS:-MaxPass2026!}"
AD_FORWARDER="${AD_FORWARDER:-1.1.1.1}"
ENABLE_APP_SHARE="${ENABLE_APP_SHARE:-0}"

SAMBA_CONF="/etc/samba/smb.conf"

if [ ! -f /var/lib/samba/.provisioned ]; then
    echo "Provisioning Samba AD DC: Realm=${AD_REALM}, Domain=${AD_DOMAIN}..."
    rm -f /etc/samba/smb.conf /etc/krb5.conf
    rm -rf /var/lib/samba/private/* /var/lib/samba/sysvol/*

    samba-tool domain provision \
        --use-rfc2307 \
        --realm="${AD_REALM}" \
        --domain="${AD_DOMAIN}" \
        --server-role=dc \
        --dns-backend=SAMBA_INTERNAL \
        --adminpass="${AD_ADMIN_PASS}" \
        --option="dns forwarder = ${AD_FORWARDER}" \
        --option="ldap server require strong auth = no"

    cp /var/lib/samba/private/krb5.conf /etc/krb5.conf

    # Disable password complexity / age limits for lab convenience
    samba-tool domain passwordsettings set --complexity=off --min-pwd-length=6 --max-pwd-age=0 --min-pwd-age=0

    # Create test user
    samba-tool user create "${AD_TEST_USER}" "${AD_TEST_PASS}" \
        --given-name="Max" \
        --surname="Mustermann" \
        --userou="CN=Users"

    if [ "${ENABLE_APP_SHARE}" = "1" ]; then
        mkdir -p /srv/samba/shared
        chmod 0777 /srv/samba/shared
        echo "Top-secret file from untrusted AD ${AD_REALM}!" > /srv/samba/shared/welcome.txt

        cat >> "${SAMBA_CONF}" <<EOF

[shared]
    path = /srv/samba/shared
    read only = no
    guest ok = no
EOF

        # Create HTTP service account + keytab for Negotiate/Kerberos HTTP SSO test
        samba-tool user create http-app "HttpSvcPass2026!" --random-password || true
        samba-tool spn add "HTTP/app.${AD_DNS_DOMAIN}" http-app || true
        samba-tool spn add "HTTP/app.${AD_DNS_DOMAIN}@${AD_REALM}" http-app || true
        samba-tool spn add "HTTP/$(hostname -s).${AD_DNS_DOMAIN}" http-app || true
        samba-tool domain exportkeytab /etc/krb5.http.keytab --principal="HTTP/app.${AD_DNS_DOMAIN}" || true
        samba-tool domain exportkeytab /etc/krb5.http.keytab --principal="HTTP/$(hostname -s).${AD_DNS_DOMAIN}" || true
        chmod 644 /etc/krb5.http.keytab || true
    fi

    touch /var/lib/samba/.provisioned
fi

# Start Samba AD DC in background first so internal DNS comes up and we can register app/files A-records
samba -i --no-process-group &
SAMBA_PID=$!

# Wait for Samba DNS & LDAP to listen
for i in $(seq 1 30); do
    if samba-tool dns zonelist 127.0.0.1 -U "Administrator%${AD_ADMIN_PASS}" >/dev/null 2>&1; then
        break
    fi
    sleep 1
done

if [ "${ENABLE_APP_SHARE}" = "1" ]; then
    MY_IP="$(hostname -i | awk '{print $1}')"
    HOST_SHORT="$(hostname -s | tr '[:lower:]' '[:upper:]')"
    samba-tool dns add 127.0.0.1 "${AD_DNS_DOMAIN}" app A "${MY_IP}" -U "Administrator%${AD_ADMIN_PASS}" >/dev/null 2>&1 || true
    samba-tool dns add 127.0.0.1 "${AD_DNS_DOMAIN}" files A "${MY_IP}" -U "Administrator%${AD_ADMIN_PASS}" >/dev/null 2>&1 || true
    samba-tool spn add "cifs/files.${AD_DNS_DOMAIN}" "${HOST_SHORT}$" >/dev/null 2>&1 || true
    samba-tool spn add "HOST/files.${AD_DNS_DOMAIN}" "${HOST_SHORT}$" >/dev/null 2>&1 || true

    echo "Starting HTTP SPNEGO/Kerberos test endpoint on port 80 (app.${AD_DNS_DOMAIN})..."
    KRB5_KTNAME=/etc/krb5.http.keytab python3 /http_spnego_server.py &
fi

wait "${SAMBA_PID}"
