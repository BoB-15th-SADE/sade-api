#!/bin/sh
# Creates a self-signed development certificate on first start. Mount real certificates
# at /etc/nginx/certs (tls.crt, tls.key) to use them instead.
set -eu
dir=/etc/nginx/certs
if [ -s "$dir/tls.crt" ] && [ -s "$dir/tls.key" ]; then
    exit 0
fi
mkdir -p "$dir"
openssl req -x509 -nodes -newkey rsa:2048 -days 825 \
    -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
    -keyout "$dir/tls.key" -out "$dir/tls.crt"
chmod 600 "$dir/tls.key"
echo "10-dev-cert.sh: created a self-signed development certificate for localhost"
