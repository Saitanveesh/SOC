#!/usr/bin/env bash
# Create a small lab CA and a console certificate with openssl.
# Run this in the college lab on the management machine only.
# Private keys stay on that machine; never commit them.
set -euo pipefail

OUT_DIR="${1:-./lab-tls}"
HOSTNAME_FOR_CERT="${2:-soc-console.lab.example}"
DAYS="${3:-825}"

if ! command -v openssl >/dev/null 2>&1; then
  echo "ERROR: openssl is required (install from the offline repository)." >&2
  exit 1
fi
mkdir -p "$OUT_DIR"
chmod 700 "$OUT_DIR"

if [ ! -f "$OUT_DIR/lab-ca.key" ]; then
  openssl genrsa -out "$OUT_DIR/lab-ca.key" 3072
  openssl req -x509 -new -nodes -key "$OUT_DIR/lab-ca.key" -sha256 \
    -days 1825 -out "$OUT_DIR/lab-ca.crt" \
    -subj "/CN=SOC Lab CA/O=Cyber Range"
  echo "Created lab CA in $OUT_DIR (keep lab-ca.key offline and private)."
fi

openssl genrsa -out "$OUT_DIR/console.key" 3072
openssl req -new -key "$OUT_DIR/console.key" -out "$OUT_DIR/console.csr" \
  -subj "/CN=$HOSTNAME_FOR_CERT/O=Cyber Range"
printf "subjectAltName=DNS:%s,DNS:localhost,IP:127.0.0.1\n" \
  "$HOSTNAME_FOR_CERT" > "$OUT_DIR/console.ext"
openssl x509 -req -in "$OUT_DIR/console.csr" -CA "$OUT_DIR/lab-ca.crt" \
  -CAkey "$OUT_DIR/lab-ca.key" -CAcreateserial -sha256 -days "$DAYS" \
  -out "$OUT_DIR/console.crt" -extfile "$OUT_DIR/console.ext"
chmod 600 "$OUT_DIR/console.key" "$OUT_DIR/lab-ca.key"
rm -f "$OUT_DIR/console.csr" "$OUT_DIR/console.ext"

echo "Console certificate: $OUT_DIR/console.crt"
echo "Start with: SOC_TLS_CERT=$OUT_DIR/console.crt \\"
echo "  SOC_TLS_KEY=$OUT_DIR/console.key SOC_TLS_CA=$OUT_DIR/lab-ca.crt \\"
echo "  python3 -m soc serve --mode laboratory --host <management-address>"
echo "Install lab-ca.crt in the blue-team browser trust store."
