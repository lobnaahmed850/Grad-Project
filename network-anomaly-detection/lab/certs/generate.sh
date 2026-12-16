#!/usr/bin/env bash
# Generate the lab's private CA, the web server certificate and the SSH key used between lab hosts.
# The keys are local to each checkout and are never committed (see .gitignore in this folder).
# Safe to rerun: existing files are kept unless FORCE=1.
set -euo pipefail
cd "$(dirname "$0")"

if [ "${FORCE:-0}" = "1" ]; then
  rm -f ca.key ca.crt ca.srl web.key web.csr web.crt lab_key lab_key.pub
fi

if [ ! -f ca.key ] || [ ! -f ca.crt ]; then
  openssl req -x509 -newkey rsa:4096 -sha256 -nodes -days 3650 \
    -subj "/CN=NetGuard Lab CA" -keyout ca.key -out ca.crt
  rm -f web.crt
fi

if [ ! -f web.key ] || [ ! -f web.crt ]; then
  openssl req -newkey rsa:2048 -sha256 -nodes -subj "/CN=web.corp.lab" -keyout web.key -out web.csr
  openssl x509 -req -in web.csr -CA ca.crt -CAkey ca.key -CAcreateserial -sha256 -days 825 \
    -extfile web.ext -out web.crt
fi

if [ ! -f lab_key ] || [ ! -f lab_key.pub ]; then
  rm -f lab_key lab_key.pub
  ssh-keygen -q -t ed25519 -N "" -C "netguard-lab" -f lab_key
fi

chmod 600 ca.key web.key lab_key
echo "Lab certificates and SSH key are ready in $(pwd)"
