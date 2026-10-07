#!/bin/sh
# Regenerate test-only TLS assets: OPENSSL=/path/to/openssl sh tests/assets/generate.sh
# Requires OpenSSL with `x509 -not_before` and `-not_after` (OpenSSL 3.4+).
# Keys/certificates are randomly regenerated, with fixed subjects, serials,
# extensions and validity windows. No certificate is installed into system trust.
# Only public CA certificates and test server private keys are retained.
set -eu
OPENSSL=${OPENSSL:-openssl}
assets=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM

cat > "$work/ca.ext" <<'EOF'
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
EOF
cat > "$work/localhost.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
EOF
cat > "$work/hostname-mismatch.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:wrong.example.test
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
EOF

make_key_and_request() {
  "$OPENSSL" genrsa -out "$work/$1-key.pem" 2048
  "$OPENSSL" req -new -sha256 -key "$work/$1-key.pem" \
    -subj "/CN=$2" -out "$work/$1.csr"
}

make_ca() {
  make_key_and_request "$1" "$2"
  "$OPENSSL" x509 -req -sha256 -in "$work/$1.csr" \
    -signkey "$work/$1-key.pem" -set_serial "$3" \
    -not_before 20000101000000Z -not_after 20450101000000Z \
    -extfile "$work/ca.ext" -out "$assets/$1.pem"
}

make_ca ca 'RouterOS transport test CA' 1
make_ca unrelated-ca 'Unrelated RouterOS test CA' 2

make_leaf() {
  make_key_and_request "$1" "$2"
  "$OPENSSL" x509 -req -sha256 -in "$work/$1.csr" \
    -CA "$assets/ca.pem" -CAkey "$work/ca-key.pem" -set_serial "$3" \
    -not_before "$4" -not_after "$5" -extfile "$work/$6.ext" \
    -out "$assets/$1.pem"
  cp "$work/$1-key.pem" "$assets/$1-key.pem"
}

make_leaf localhost localhost 10 20200101000000Z 20400101000000Z localhost
make_leaf hostname-mismatch wrong.example.test 11 20200101000000Z 20400101000000Z hostname-mismatch
make_leaf expired localhost 12 20100101000000Z 20110101000000Z localhost

make_key_and_request self-signed localhost
"$OPENSSL" x509 -req -sha256 -in "$work/self-signed.csr" \
  -signkey "$work/self-signed-key.pem" -set_serial 13 \
  -not_before 20200101000000Z -not_after 20400101000000Z \
  -extfile "$work/localhost.ext" -out "$assets/self-signed.pem"
cp "$work/self-signed-key.pem" "$assets/self-signed-key.pem"
# These private keys are intentionally public test fixtures, not credentials.
chmod 644 "$assets"/*-key.pem
