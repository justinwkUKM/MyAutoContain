#!/usr/bin/env bash
# =============================================================================
# MyAutoContain — Local Root CA + SPIFFE-SAN mTLS Certificate Generator
# =============================================================================
# Generates into deployment/certs/ (gitignored):
#   - ca.key / ca.crt             : Local Vela Fulfillment Root CA
#   - <service>.key / <service>.crt : Leaf mTLS certs with SPIFFE URI SAN
#                                     (URI:spiffe://vela.internal/...)
#   - jwt_es256.key / jwt_es256.pub : P-256 ECDSA keypair for ES256 JWT-SVIDs
#   - caep.key                   : Separate P-256 key for event signing
#
# Usage:
#   ./deployment/generate_certs.sh          # generate if missing
#   ./deployment/generate_certs.sh --force  # regenerate all certs
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CERT_DIR="${CERT_DIR:-${SCRIPT_DIR}/certs}"
FORCE="${1:-}"

if ! command -v openssl >/dev/null 2>&1; then
    echo "ERROR: openssl CLI is required but not found in PATH." >&2
    exit 1
fi

if [[ "${FORCE}" == "--force" ]]; then
    rm -rf "${CERT_DIR}"
fi

mkdir -p "${CERT_DIR}"

# 1. Local Root CA (X.509 v3 extensions required by Python 3.13+ VERIFY_X509_STRICT)
if [[ ! -f "${CERT_DIR}/ca.crt" || ! -f "${CERT_DIR}/ca.key" ]]; then
    echo "[certs] Generating local Vela Fulfillment Root CA..."
    local_ca_cfg="${CERT_DIR}/ca.cnf"
    cat > "${local_ca_cfg}" <<EOF
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no

[dn]
CN = Vela Fulfillment Local Root CA
O = Vela Fulfillment

[v3_ca]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
EOF
    openssl ecparam -name prime256v1 -genkey -noout -out "${CERT_DIR}/ca.key"
    openssl req -x509 -new -nodes \
        -key "${CERT_DIR}/ca.key" \
        -sha256 -days 365 \
        -config "${local_ca_cfg}" \
        -out "${CERT_DIR}/ca.crt"
    rm -f "${local_ca_cfg}"
fi

# 2. ES256 keypair for JWT-SVIDs
if [[ ! -f "${CERT_DIR}/jwt_es256.key" || ! -f "${CERT_DIR}/jwt_es256.pub" ]]; then
    echo "[certs] Generating ES256 (P-256) JWT-SVID signing keypair..."
    openssl ecparam -name prime256v1 -genkey -noout -out "${CERT_DIR}/jwt_es256.key"
    openssl ec -in "${CERT_DIR}/jwt_es256.key" -pubout -out "${CERT_DIR}/jwt_es256.pub" 2>/dev/null
fi

# 3. Helper to mint a leaf mTLS certificate with SPIFFE URI SAN + DNS SANs
issue_leaf_cert() {
    local name="$1"
    local spiffe_uri="$2"
    local dns_sans="$3"

    if [[ -f "${CERT_DIR}/${name}.crt" && -f "${CERT_DIR}/${name}.key" ]]; then
        return 0
    fi

    echo "[certs] Issuing mTLS leaf cert for ${name} (${spiffe_uri})..."
    local ext_file="${CERT_DIR}/${name}.ext"
    cat > "${ext_file}" <<EOF
basicConstraints=critical,CA:FALSE
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth,clientAuth
subjectAltName=${dns_sans},URI:${spiffe_uri}
EOF

    openssl ecparam -name prime256v1 -genkey -noout -out "${CERT_DIR}/${name}.key"
    openssl req -new \
        -key "${CERT_DIR}/${name}.key" \
        -subj "/CN=${name}/O=Vela Fulfillment" \
        -out "${CERT_DIR}/${name}.csr"

    openssl x509 -req \
        -in "${CERT_DIR}/${name}.csr" \
        -CA "${CERT_DIR}/ca.crt" \
        -CAkey "${CERT_DIR}/ca.key" \
        -CAcreateserial \
        -out "${CERT_DIR}/${name}.crt" \
        -days 90 \
        -sha256 \
        -extfile "${ext_file}" 2>/dev/null

    rm -f "${CERT_DIR}/${name}.csr" "${ext_file}"
}

# Control plane, PEPs, token issuer, and internal backends
issue_leaf_cert "control-plane" "spiffe://vela.internal/ns/prod/sa/control-plane" "DNS:control-plane,DNS:localhost,IP:127.0.0.1"
issue_leaf_cert "pep-1"         "spiffe://vela.internal/ns/prod/sa/pep-gateway"   "DNS:pep-1,DNS:pep-gateway,DNS:localhost,IP:127.0.0.1"
issue_leaf_cert "pep-2"         "spiffe://vela.internal/ns/prod/sa/pep-gateway"   "DNS:pep-2,DNS:pep-gateway,DNS:localhost,IP:127.0.0.1"
issue_leaf_cert "token-issuer"  "spiffe://vela.internal/ns/prod/sa/token-issuer"  "DNS:token-issuer,DNS:localhost,IP:127.0.0.1"
issue_leaf_cert "svc-orders"    "spiffe://vela.internal/ns/prod/sa/svc-orders"    "DNS:svc-orders,DNS:localhost,IP:127.0.0.1"
issue_leaf_cert "svc-billing"   "spiffe://vela.internal/ns/prod/sa/svc-billing"   "DNS:svc-billing,DNS:localhost,IP:127.0.0.1"
issue_leaf_cert "vault"         "spiffe://vela.internal/ns/prod/sa/vault"         "DNS:vault,DNS:localhost,IP:127.0.0.1"
issue_leaf_cert "decoy-vault"   "spiffe://vela.internal/ns/decoy/sa/decoy-vault"  "DNS:decoy-vault,DNS:localhost,IP:127.0.0.1"
issue_leaf_cert "staging-worker" "spiffe://vela.internal/ns/staging/sa/staging-worker" "DNS:staging-worker,DNS:localhost,IP:127.0.0.1"

chmod 600 "${CERT_DIR}"/*.key
chmod 644 "${CERT_DIR}"/*.crt "${CERT_DIR}/jwt_es256.pub"


issue_leaf_cert "operator" "spiffe://vela.internal/ns/ops/sa/operator" "DNS:operator"
issue_leaf_cert "approver" "spiffe://vela.internal/ns/ops/sa/approver" "DNS:approver"
issue_leaf_cert "agent-refund-bot" "spiffe://vela.internal/ns/prod/sa/agent-refund-bot" "DNS:agent-refund-bot"
if [[ ! -f "${CERT_DIR}/caep.key" ]]; then
    openssl ecparam -name prime256v1 -genkey -noout -out "${CERT_DIR}/caep.key"
fi
chmod 600 "${CERT_DIR}"/*.key
# Restrict host traversal while allowing the non-root container UID to read
# only its own projected files, including on native Linux bind mounts.
install -d -m 700 "${CERT_DIR}/runtime"
for svc in control-plane pep-1 pep-2 token-issuer svc-orders svc-billing vault decoy-vault; do
    dst="${CERT_DIR}/runtime/${svc}"
    install -d -m 755 "$dst"
    for file in ca.crt "$svc.crt" "$svc.key"; do
        install -m 444 "${CERT_DIR}/$file" "$dst/$file"
    done
    case "$svc" in
        control-plane) install -m 444 "${CERT_DIR}/caep.key" "$dst/caep.key" ;;
        token-issuer) install -m 444 "${CERT_DIR}/jwt_es256.key" "$dst/jwt_es256.key" ;;
        pep-*) install -m 444 "${CERT_DIR}/jwt_es256.pub" "$dst/jwt_es256.pub" ;;
    esac
done
echo "[certs] Done. Certificates written to ${CERT_DIR} (gitignored)."
