# caas-server

Crypto as a service: a Spring Boot REST API that encrypts, signs, makes data keys and hashes for registered applications. Each application calls it with its own API key and names keys by alias. The keys are stored in PostgreSQL, wrapped by a master key that never leaves [HashiCorp Vault](#where-does-vault-come-in).

The main README explains the ideas behind it: [why services shouldn't hold their keys](../README.md#caas-why), [the token format](../README.md#self-describing-ciphertext) that lets a ciphertext survive a key rotation, and [how rotation works](../README.md#caas-rotation). This page is the reference: how to start the server, what the API looks like and how it is configured.

## How do I start it?

You need JDK 27, Maven 3.9 and Docker.

1. PostgreSQL has to run on your machine, on port 5432 ([setup](../README.md)). Then start Vault from the repository root. It listens on 127.0.0.1, port 8200, so other machines can't reach it:

   ```bash
   docker compose up -d --wait
   ```

   The first time, the `vault-init` container initialises Vault and creates what the server needs. Vault starts again together with Docker. It is sealed after every restart, and the `vault-unseal` container unseals it within seconds. PostgreSQL is shared by all my projects; the tables of this one are in the schema `caas`. If something is wrong with Vault, `docker compose logs vault-init` says why.

2. Start the server with the `dev` profile:
   - **IntelliJ:** in the run configuration of `CaasServerApplication`, set **Active profiles** to `dev`, or add the environment variable `SPRING_PROFILES_ACTIVE=dev`.
   - **Command line,** from the repository root:

     ```bash
     mvn -q -pl caas-server -am package -DskipTests
     java -jar caas-server/target/caas-server.jar --spring.profiles.active=dev
     ```

3. Check it. The startup banner shows the address and port, the database, Vault and the profile. Then call the admin API with the dev admin key. On a fresh dev database it lists the two demo applications:

   ```bash
   curl -s -H 'X-API-Key: dev-admin-key' http://localhost:8080/api/v1/admin/apps
   ```

Without the `dev` profile, startup stops with "must not be blank" for `caas.vault.roleId` and `caas.vault.secretId`. That's deliberate: outside dev, the server's Vault login must come from the environment.

## How do I try it with curl?

This registers an application, creates a key, encrypts `hello` and decrypts it again. It needs [jq](https://jqlang.org/). Application names are unique, so change `smoke` to run it a second time:

```bash
A='-H X-API-Key:dev-admin-key -H Content-Type:application/json'
APP=$(curl -s $A -d '{"name":"smoke","owner":"me"}' localhost:8080/api/v1/admin/apps)
KEY=$(echo "$APP" | jq -r .apiKey); ID=$(echo "$APP" | jq -r .id)
ALIAS=$(curl -s $A -d '{"profile":"JWE-A256KW","environment":"DEV","validityYears":1}' localhost:8080/api/v1/admin/apps/$ID/keys | jq -r .alias)
TOKEN=$(curl -s -H "X-API-Key: $KEY" -H Content-Type:application/json -d "{\"keyAlias\":\"$ALIAS\",\"plaintext\":\"aGVsbG8=\"}" localhost:8080/api/v1/crypto/encrypt | jq -r .ciphertext)
curl -s -H "X-API-Key: $KEY" -H Content-Type:application/json -d "{\"ciphertext\":\"$TOKEN\"}" localhost:8080/api/v1/crypto/decrypt | jq -r .plaintext   # aGVsbG8=
```

Run it in bash. fish and zsh don't split `$A` into separate options.

Swagger UI at http://localhost:8080/swagger-ui.html does the same in the browser. The [Insomnia collection](../insomnia/README.md) calls every endpoint, with an environment for each of DEV, SIT, UAT and PROD. [caas-console](../caas-console/README.md) is the web UI for the admin endpoints.

## What does the API look like?

Every call sends a key in the `X-API-Key` header.

**An application** uses its own API key for the crypto API. Binary fields are standard base64, and a `?` marks an optional field. Another application's alias answers 404, the same as an unknown one, so aliases can't be probed.

<img src="images/tables/README/what-does-the-api-look-like.webp" width="832" alt="Table: What does the API look like? (POST /api/v1/crypto/encrypt, POST /api/v1/crypto/decrypt, POST /api/v1/crypto/reencrypt, POST /api/v1/crypto/sign, POST /api/v1/crypto/verify, POST /api/v1/crypto/resign, POST …)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: What does the API look like? -->
| Call | Body | Result |
|---|---|---|
| `POST /api/v1/crypto/encrypt` | `keyAlias`, `plaintext`, `aad?` | `keyAlias`, `ciphertext` (a JWE) |
| `POST /api/v1/crypto/decrypt` | `ciphertext`, `aad?` | `keyAlias`, `plaintext`. The key comes from the token's `kid` |
| `POST /api/v1/crypto/reencrypt` | `ciphertext`, `aad?`, `targetKeyAlias?` | `keyAlias`, `ciphertext`, for example after a rotation. Never shows the plaintext |
| `POST /api/v1/crypto/sign` | `keyAlias`, `message` | `keyAlias`, `signature` (an HMAC, as a detached JWS) |
| `POST /api/v1/crypto/verify` | `message`, `signature` | `keyAlias`, `valid` (a mismatch is `valid: false`, not an error) |
| `POST /api/v1/crypto/resign` | `message`, `signature`, `targetKeyAlias?` | `keyAlias`, `signature`, made with the newest key (a mismatch is 422 `SIGNATURE_INVALID`) |
| `POST /api/v1/crypto/datakey` | `keyAlias` (an `AES256-KW` key), `keyBits?` (128 or 256) | `keyAlias`, `plaintextKey`, `encryptedKey` (a JWE with `typ` `caas-dek`) |
| `POST /api/v1/crypto/datakey/decrypt` | `encryptedKey` | `keyAlias`, `plaintextKey` |
| `POST /api/v1/crypto/datakey/rewrap` | `encryptedKey`, `targetKeyAlias?` | `keyAlias`, `encryptedKey` |
| `POST /api/v1/crypto/hash` | `algorithm` (SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-512, BLAKE2b-512 or BLAKE3-256), `data` | `algorithm`, `digest` (hex) |
| `POST /api/v1/crypto/decode` | `token` (a JWE) | its five parts, decoded. Uses no key |
| `GET /api/v1/keys`, `GET /api/v1/keys/{alias}` | | the caller's own keys, with their status and `rotatedTo` |

</details>

**An operator** uses the admin key for the admin API:

<img src="images/tables/README/an-operator-uses-the-admin-key-for-the-admin-api.webp" width="700" alt="Table: An operator uses the admin key for the admin API (POST /api/v1/admin/apps, GET /api/v1/admin/apps, GET /api/v1/admin/apps/{appId}, POST /api/v1/admin/apps/{appId}/keys, GET …)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: An operator uses the admin key for the admin API -->
| Call | Purpose |
|---|---|
| `POST /api/v1/admin/apps` | Register an application (`name`, `owner`, `description?`). The answer holds its API key, once |
| `GET /api/v1/admin/apps`, `GET /api/v1/admin/apps/{appId}` | Applications, with key counts by status |
| `POST /api/v1/admin/apps/{appId}/keys` | Create a key (`profile`, `environment`, `validityYears`, `description?`) |
| `GET /api/v1/admin/apps/{appId}/keys?environment=&status=&profile=` | The key inventory, most recently changed first |
| `GET /api/v1/admin/keys/{alias}` | One key, with its rotation chain |
| `POST /api/v1/admin/keys/{alias}/rotate` | Rotate (`validityYears?`, `oldKeyExpiresAt?`). The answer is the new key |
| `POST /api/v1/admin/keys/{alias}/disable`, `/enable` | Emergency stop, and its undo |

</details>

The main README lists the [key profiles](../README.md#caas-api) and says [which calls each key status allows](../README.md#caas-rotation).

## What does the `dev` profile set?

<img src="images/tables/README/what-does-the-dev-profile-set.webp" width="860" alt="Table: What does the dev profile set? (Listens on (server.address), Vault (caas.vault.address), Vault login (AppRole), Admin key, Master key file from before Vault, Demo data)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: What does the dev profile set? -->
| Setting | With `dev` | Without it |
|---|---|---|
| Listens on (`server.address`) | `127.0.0.1` only | Every network interface |
| Vault (`caas.vault.address`) | `http://127.0.0.1:8200` | `CAAS_VAULT_ADDR`, with the same default |
| Vault login (AppRole) | `dev-caas-server-role` and `dev-caas-server-secret` | `CAAS_VAULT_ROLE_ID` and `CAAS_VAULT_SECRET_ID`, required |
| Admin key | Read from Vault at startup: `admin-api-key` in `secret/caas/server`, which `vault/init.sh` sets to `dev-admin-key` | Read from the same Vault entry |
| Master key file from before Vault | `~/.caas/master-key.p12`, password `dev-master-password`. Read only to move its keys under Vault | `CAAS_MASTER_KEYSTORE` and `CAAS_MASTER_KEYSTORE_PASSWORD` |
| Demo data | `demo-orders` (2 keys) and `trading-partner` (9 keys), created at startup if the database has no applications | None |

</details>

The database settings don't depend on the profile: `POSTGRES_HOST` (default `localhost`), `POSTGRES_PORT` (`5432`), `POSTGRES_DB` (`postgres`), and `POSTGRES_USER` and `POSTGRES_PASSWORD` (both `admin`).

> **The dev secrets are public.** `dev-admin-key`, `caas_dev-demo-key`, the Vault logins and `dev-master-password` are written in this repository. That's why the dev profile sets `server.address` to `127.0.0.1`, and why Vault listens on 127.0.0.1 too: only programs on this machine can reach them. Don't override it with `--server.address` or `SERVER_ADDRESS` while the dev profile is on. Without the profile, the server listens on every interface and its Vault login comes from the environment.

### The demo data

The demo keys mix encryption, HMAC and key-wrapping keys across DEV, SIT, UAT and PROD, dated over the last six weeks, with one rotated pair and one disabled key. They're real keys, wrapped by the master key, so they work. `trading-partner` has a fixed API key, `caas_dev-demo-key`. In Swagger UI, **Authorize** with it and call `encrypt` with any Active key of `trading-partner`, or list its keys:

```bash
curl -s -H 'X-API-Key: caas_dev-demo-key' http://localhost:8080/api/v1/keys
```

If the database already has applications, nothing is created and the log says "Demo data skipped".

The demo data stays in the database when you later start the server without the `dev` profile. That server refuses `caas_dev-demo-key`, because the key is public, so nobody can open trading-partner with it.

## Where does Vault come in?

Vault holds the server's two secrets, the master key and the admin API key. Postgres keeps everything else, and none of its keys can be used without Vault.

**The master key** is a Transit key, `caas-master`. The server sends a key's material to Vault, which encrypts it with AES-256-GCM and sends back `vault:v1:…`. Postgres stores that text in `wrapped_material`, and `vault-transit:caas-master` in `master_key_alias`. The master key can't be exported, not even with Vault's root token.

**The admin API key** is in Vault's key-value store, at `secret/caas/server`. The server reads it once, at startup. If you change it there, restart the server and give the console the new key too.

**The server signs in with AppRole**, Vault's login for programs. Its policy lets it encrypt, decrypt and rewrap with `caas-master`, and read `secret/caas/server`. It can't read, rotate or export the master key. When its token expires or is revoked, it signs in again.

> **Keep Vault's data safe.** Every key in the database is wrapped by `caas-master`, which exists only in Vault. Vault keeps its data in the Docker volume `learning-crypto_caas-vault-data`, and its unseal key and root token in `learning-crypto_caas-vault-init`. Losing either makes every key unreadable, and with them everything they encrypted. `docker compose down -v` deletes both.

### What happens at every start?

The server brings the stored keys up to date:

- **After a rotation of the master key,** keys move to the new version. Older versions keep decrypting. On the next start the server rewraps every key with the newest version, inside Vault, and logs "Rewrapped 11 keys with version 2 of the Vault master key". A key's `updated_at` doesn't change.
- **Keys from before Vault** move on the first start. Keys wrapped by `~/.caas/master-key.p12` are unwrapped with it and wrapped by Vault, and the log says "Moved 11 keys from the master key in … to Vault". From then on the server doesn't need the file. The move is one way: a server from before Vault can't read the moved keys.
- **Without Vault** the server doesn't start. It says "cannot reach Vault at http://127.0.0.1:8200" when Vault is down, and "Vault is sealed" when Vault has just restarted. Wait a few seconds until `vault-unseal` has unsealed it. If it stays sealed, `docker compose up -d` starts that container again.

### How is Vault set up?

`docker-compose.yml` runs `vault/init.sh` in the `vault-init` container on every `up`. The first time, it initialises Vault with a single unseal key. After that, it unseals Vault and adds anything missing. It keeps what's already there, such as a changed admin key or password, except the two policies and caas-server's AppRole role, which it writes back as the script has them.

The `vault-unseal` container keeps running and looks at Vault every five seconds. When Vault is sealed, for example because Docker has restarted, it unseals it with the stored key ([vault/unseal.sh](../vault/unseal.sh)).

To look around, open http://127.0.0.1:8200/ui and sign in with the method **Username**, user `admin` and password `admin`. Under **transit**, `caas-master` shows the master key's versions and has **Rotate**. Under **secret**, `caas/server` holds the admin key.

The audit log records every request, with secrets replaced by HMACs:

```bash
docker exec caas-vault cat /vault/logs/audit.log
```

The root token stays in its volume. If you need it:

```bash
docker run --rm --user root --entrypoint cat -v learning-crypto_caas-vault-init:/init hashicorp/vault:2.2.2 /init/root-token
```

The web UI follows your desktop's dark mode, and Vault 2.2.2 Community hides the **Appearance** switch that Enterprise has. For a light UI, paste this into the browser console (F12) on the Vault tab:

```js
localStorage.setItem("vault:prefs:theme", JSON.stringify("light")); location.reload();
```

The browser keeps it for that address only: `localhost` and `127.0.0.1` count as two sites. Firefox asks you to type `allow pasting` first. `localStorage.removeItem("vault:prefs:theme")` goes back to following the desktop.

### How safe is this setup?

On one machine it is hardly safer than the PKCS12 file was, because the unseal key sits in a Docker volume next to Vault's data. What it shows is the architecture: a master key that can't leave its store, a policy for each client, an audit log, and rotation without the application re-encrypting anything. Real deployments unseal Vault automatically, through a cloud KMS or an HSM.

## How do I run the tests?

```bash
mvn -pl caas-server -am verify
```

The tests start their own PostgreSQL and Vault with Testcontainers, so Docker must be running. The test Vault is set up by the same `vault/config/vault.hcl` and `vault/init.sh` as the compose one, so a permission missing from the script fails the tests. They don't use the compose database or Vault.
