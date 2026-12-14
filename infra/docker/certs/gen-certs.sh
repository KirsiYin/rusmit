#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CERT_FILE="${SCRIPT_DIR}/pure-ftpd.pem"

if [[ "${1:-}" != "--force" && -s "${CERT_FILE}" ]]; then
  echo "TLS certificate already exists at ${CERT_FILE}"
  exit 0
fi

TMP_KEY="$(mktemp)"
TMP_CERT="$(mktemp)"
trap 'rm -f "${TMP_KEY}" "${TMP_CERT}"' EXIT

openssl req -x509 -nodes -days 3650 -newkey rsa:2048 \
  -keyout "${TMP_KEY}" \
  -out "${TMP_CERT}" \
  -subj "/C=US/ST=Oregon/L=Portland/O=rusmit-testbed/CN=127.0.0.1" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" >/dev/null 2>&1

cat "${TMP_KEY}" "${TMP_CERT}" > "${CERT_FILE}"
chmod 600 "${CERT_FILE}"

echo "Generated self-signed FTPS certificate at ${CERT_FILE}"
