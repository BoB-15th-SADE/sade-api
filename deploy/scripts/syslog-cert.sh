#!/bin/sh
# The syslog TLS certificate in the syslog-certs volume (compose.yaml service syslog-certs), made for SADE_SYSLOG_HOST:
# the name or IP address other servers send syslog to. Senders check the certificate against that name, so a
# certificate made for another name (localhost, an older address) fails the TLS handshake.
#   - No certificate yet: make one.
#   - A certificate this script made (.sade-host holds the name it was made for) for another name: make it again.
#   - A certificate made before .sade-host existed is recognized by its DNS:vector entry and self-signature, and made
#     again when it does not carry SADE_SYSLOG_HOST (an IP address must be an IP: entry).
#   - Your own certificate (server.crt/server.key put in the volume, no .sade-host): left alone. Its names are yours.
# An IP address goes in as both IP: (OpenSSL, Go, Python, Fluent Bit compare IP: entries) and DNS: (rsyslog x509/name
# compares the text).
set -eu
DIR=${SADE_CERT_DIR:-/certs}
HOST=${SADE_SYSLOG_HOST:-localhost}
CRT=$DIR/server.crt
KEY=$DIR/server.key
MARK=$DIR/.sade-host

is_ip() { printf '%s' "$1" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$|:'; }

make_cert() {
  if is_ip "$HOST"; then san="IP:$HOST,DNS:$HOST"; else san="DNS:$HOST"; fi
  [ "$HOST" = vector ] || san="$san,DNS:vector"
  [ "$HOST" = localhost ] || san="$san,DNS:localhost"
  openssl req -x509 -newkey rsa:2048 -nodes -days 825 -subj "/CN=$HOST" -addext "subjectAltName=$san" \
    -keyout "$KEY.new" -out "$CRT.new" 2>/dev/null
  chmod 644 "$CRT.new"
  chmod 600 "$KEY.new"
  mv "$KEY.new" "$KEY"
  mv "$CRT.new" "$CRT"
  printf '%s\n' "$HOST" > "$MARK"
  echo "syslog certificate made for $HOST ($san)"
}

if [ ! -s "$CRT" ] || [ ! -s "$KEY" ]; then
  make_cert
  exit 0
fi
if [ -f "$MARK" ]; then
  if [ "$(cat "$MARK")" = "$HOST" ]; then
    echo "syslog certificate already made for $HOST"
  else
    echo "syslog certificate was made for $(cat "$MARK"), SADE_SYSLOG_HOST is $HOST: making it again"
    make_cert
  fi
  exit 0
fi
text=$(openssl x509 -in "$CRT" -noout -text 2>/dev/null || true)
subject=$(openssl x509 -in "$CRT" -noout -subject -nameopt RFC2253 2>/dev/null || true)
issuer=$(openssl x509 -in "$CRT" -noout -issuer -nameopt RFC2253 2>/dev/null || true)
if printf '%s' "$text" | grep -q 'DNS:vector' && [ "${subject#subject=}" = "${issuer#issuer=}" ]; then
  if is_ip "$HOST"; then want="IP Address:$HOST"; else want="DNS:$HOST"; fi
  if printf '%s' "$text" | grep -Fq "$want" && [ "${subject#subject=}" = "CN=$HOST" ]; then
    printf '%s\n' "$HOST" > "$MARK"
    echo "syslog certificate already made for $HOST"
  else
    echo "syslog certificate made by an earlier SADE is not for $HOST: making it again"
    make_cert
  fi
  exit 0
fi
echo "syslog certificate in the volume was not made by SADE: left as it is (${subject#subject=})"
