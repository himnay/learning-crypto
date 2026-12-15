#!/bin/sh
# Sets up the local Vault for caas-server. docker-compose.yml runs it in the vault-init container on every
# `docker compose up`: it initialises Vault once, unseals it after each restart, and creates whatever
# caas-server needs. Safe to run again: it creates only what is missing, and writes the policies and the AppRole
# role back as they are below.
#
# For local development only. The unseal key and the root token stay in the vault-init volume on this machine,
# and the dev logins below are written in this repository, like the dev profile's other secrets.
#
# Plain sh: the Vault image has no bash and no jq.
set -eu

export VAULT_ADDR="${VAULT_ADDR:-http://vault:8200}"
SECRETS_DIR="${SECRETS_DIR:-/vault/init}"
umask 077

say() { echo "vault-init: $*"; }

# `vault status` exits 0 when unsealed, 2 when sealed and 1 when Vault can't be reached.
status() {
    rc=0
    vault status >/dev/null 2>&1 || rc=$?
    echo "$rc"
}

# 1. Wait for Vault to answer.
tries=0
while [ "$(status)" -eq 1 ]; do
    tries=$((tries + 1))
    if [ "$tries" -ge 60 ]; then
        say "no answer from Vault at $VAULT_ADDR"
        exit 1
    fi
    sleep 1
done

# 2. Initialise once. A single unseal key is enough on one dev machine.
rc=0
vault operator init -status >/dev/null 2>&1 || rc=$?
if [ "$rc" -eq 2 ]; then
    out=$(vault operator init -key-shares=1 -key-threshold=1)
    echo "$out" | sed -n 's/^Unseal Key 1: //p' > "$SECRETS_DIR/unseal-key"
    echo "$out" | sed -n 's/^Initial Root Token: //p' > "$SECRETS_DIR/root-token"
    if [ ! -s "$SECRETS_DIR/unseal-key" ] || [ ! -s "$SECRETS_DIR/root-token" ]; then
        say "could not read the unseal key and root token from 'vault operator init'"
        exit 1
    fi
    say "initialised; the unseal key and root token are in $SECRETS_DIR"
elif [ "$rc" -ne 0 ]; then
    say "could not read Vault's init status"
    exit 1
fi

# 3. Unseal: a restarted Vault always starts sealed.
if [ "$(status)" -eq 2 ]; then
    vault operator unseal "$(cat "$SECRETS_DIR/unseal-key")" >/dev/null
    say "unsealed"
fi

# The root token sets everything up, unless the caller passes a token of its own in VAULT_TOKEN.
if [ -z "${VAULT_TOKEN:-}" ]; then
    VAULT_TOKEN=$(cat "$SECRETS_DIR/root-token")
fi
export VAULT_TOKEN

# 4. The audit log: every request and response, with secrets HMAC'd.
if ! vault audit list 2>/dev/null | grep -q '^file/'; then
    vault audit enable file file_path=/vault/logs/audit.log >/dev/null
fi

# 5. The master key: a Transit key that can't be exported, so it never leaves Vault.
if ! vault secrets list | grep -q '^transit/'; then
    vault secrets enable transit >/dev/null
fi
if ! vault read transit/keys/caas-master >/dev/null 2>&1; then
    vault write -f transit/keys/caas-master type=aes256-gcm96 >/dev/null
    say "created the Transit key caas-master"
fi

# 6. The admin API key, which caas-server reads at startup.
if ! vault secrets list | grep -q '^secret/'; then
    vault secrets enable -path=secret kv-v2 >/dev/null
fi
if ! vault kv get secret/caas/server >/dev/null 2>&1; then
    vault kv put secret/caas/server admin-api-key=dev-admin-key >/dev/null
fi

# 7. What caas-server may do, and its AppRole login.
vault policy write caas-server - >/dev/null <<'EOF'
# Wrap and unwrap key material with the master key. Nothing can read or export the key itself.
path "transit/encrypt/caas-master" { capabilities = ["update"] }
path "transit/decrypt/caas-master" { capabilities = ["update"] }
path "transit/rewrap/caas-master"  { capabilities = ["update"] }
# The admin API key.
path "secret/data/caas/server"     { capabilities = ["read"] }
EOF
if ! vault auth list | grep -q '^approle/'; then
    vault auth enable approle >/dev/null
fi
vault write auth/approle/role/caas-server token_policies=caas-server token_ttl=1h token_max_ttl=4h >/dev/null
vault write auth/approle/role/caas-server/role-id role_id=dev-caas-server-role >/dev/null
# The secret id only if it's missing (a lookup of a missing one prints nothing): replacing it, even with the same
# value, would fail caas-server's logins for a moment.
if [ -z "$(vault write -field=secret_id_accessor auth/approle/role/caas-server/secret-id/lookup \
        secret_id=dev-caas-server-secret)" ]; then
    vault write auth/approle/role/caas-server/custom-secret-id secret_id=dev-caas-server-secret >/dev/null
fi

# 8. A login for the web UI, so the root token can stay in its volume.
vault policy write caas-admin - >/dev/null <<'EOF'
# Look at and rotate the master key, and manage the stored secrets.
path "transit/keys"               { capabilities = ["list"] }
path "transit/keys/*"             { capabilities = ["read", "update"] }
path "secret/*"                   { capabilities = ["create", "read", "update", "list"] }
path "sys/policies/acl"           { capabilities = ["list"] }
path "sys/policies/acl/*"         { capabilities = ["read"] }
path "auth/approle/role/*"        { capabilities = ["read", "list"] }
EOF
if ! vault auth list | grep -q '^userpass/'; then
    vault auth enable userpass >/dev/null
fi
# The user only if it's missing, so a changed password stays changed.
if ! vault read auth/userpass/users/admin >/dev/null 2>&1; then
    vault write auth/userpass/users/admin password=dev-vault-password token_policies=caas-admin >/dev/null
fi

say "ready: UI at http://127.0.0.1:8200/ui, sign in with method Username, user admin and password" \
    "dev-vault-password, unless you changed it"
