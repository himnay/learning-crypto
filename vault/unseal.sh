#!/bin/sh
# Keeps the local Vault unsealed. Vault starts sealed after every restart, also when Docker starts it again by
# itself, and then nobody runs `docker compose up` to unseal it. docker-compose.yml runs this in the vault-unseal
# container, after vault/init.sh has initialised Vault and stored the unseal key.
#
# For local development only: a real Vault gets auto-unseal from a cloud KMS or an HSM.
set -u

SECRETS_DIR="${SECRETS_DIR:-/vault/init}"

while true; do
    # `vault status` exits 0 when unsealed, 2 when sealed and 1 when Vault can't be reached.
    rc=0
    vault status >/dev/null 2>&1 || rc=$?
    if [ "$rc" -eq 2 ] && [ -s "$SECRETS_DIR/unseal-key" ]; then
        if vault operator unseal "$(cat "$SECRETS_DIR/unseal-key")" >/dev/null; then
            echo "vault-unseal: unsealed"
        fi
    fi
    sleep 5
done
