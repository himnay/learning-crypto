# caas-server

Crypto as a service: a Spring Boot REST API that encrypts, signs, makes data keys and hashes for registered applications. Each application calls it with its own API key and names keys by alias. The keys never leave the server: they live in PostgreSQL, wrapped by a master key that never leaves [HashiCorp Vault](#where-does-vault-come-in).

Ciphertexts and encrypted data keys are JWE tokens that name their key in the header, so they still decrypt after a key rotation. The main README explains the format: [How can a ciphertext carry everything needed to decrypt it?](../README.md#self-describing-ciphertext)

## What does it do?

Every call sends a key in the `X-API-Key` header. An application uses its own API key for `/api/v1/crypto/**` and `/api/v1/keys/**`, and the admin key is for `/api/v1/admin/**`.

| Endpoint | Key | What it does |
|---|---|---|
| `POST /api/v1/crypto/encrypt` | application | Encrypts `plaintext` under `keyAlias` and returns a JWE ciphertext |
| `POST /api/v1/crypto/decrypt` | application | Opens a JWE ciphertext. The key comes from the token's `kid` |
| `POST /api/v1/crypto/reencrypt` | application | Re-encrypts a ciphertext, for example after a rotation, without returning the plaintext |
| `POST /api/v1/crypto/sign`, `/verify` | application | An HMAC signature as a detached JWS, and its check |
| `POST /api/v1/crypto/resign` | application | Checks a signature, then signs the message with the newest key, for example after a rotation |
| `POST /api/v1/crypto/datakey` | application | A fresh data key, both in plaintext and wrapped as a JWE (`typ` `caas-dek`) |
| `POST /api/v1/crypto/datakey/decrypt`, `/rewrap` | application | Unwraps a data key, or wraps it again under another key |
| `POST /api/v1/crypto/hash` | application | The digest of `data` with the named `algorithm` |
| `POST /api/v1/crypto/decode` | application | The five parts of a JWE, decoded. Uses no key |
| `GET /api/v1/keys`, `/api/v1/keys/{alias}` | application | The caller's own keys, with their status and `rotatedTo` |
| `POST`, `GET /api/v1/admin/apps` and `GET /api/v1/admin/apps/{appId}` | admin | Registers an application (its API key is shown once), lists them, reads one |
| `POST`, `GET /api/v1/admin/apps/{appId}/keys` | admin | Creates a key, and lists an application's keys |
| `GET /api/v1/admin/keys/{alias}` | admin | One key and its rotation chain |
| `POST /api/v1/admin/keys/{alias}/rotate`, `/disable`, `/enable` | admin | Rotates a key, and the emergency stop and its undo |

Swagger UI at http://localhost:8080/swagger-ui.html documents both groups, crypto and admin. [caas-console](../caas-console/README.md) is the web UI for the admin endpoints. The [Insomnia collection](../insomnia/README.md) calls every endpoint, with an environment for each of DEV, SIT, UAT and PROD.

## How do I start it?

You need JDK 27, Maven 3.9 and Docker.

1. Start PostgreSQL and Vault from the repository root. They listen on 127.0.0.1, ports 5437 and 8200, so other machines can't reach them:

   ```bash
   docker compose up -d --wait
   ```

   The first time, the `vault-init` container initialises Vault and creates what the server needs. Vault starts sealed after every restart, and the same command unseals it. The command returns once Vault is ready, and fails if `vault-init` fails: `docker compose logs vault-init` says why.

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

## What does the `dev` profile set?

| Setting | With `dev` | Without it |
|---|---|---|
| Listens on (`server.address`) | `127.0.0.1` only | Every network interface |
| Vault (`caas.vault.address`) | `http://127.0.0.1:8200` | `CAAS_VAULT_ADDR`, with the same default |
| Vault login (AppRole) | `dev-caas-server-role` and `dev-caas-server-secret` | `CAAS_VAULT_ROLE_ID` and `CAAS_VAULT_SECRET_ID`, required |
| Admin key | Read from Vault at startup: `admin-api-key` in `secret/caas/server`, which `vault/init.sh` sets to `dev-admin-key` | Read from the same Vault entry |
| Master key file from before Vault | `~/.caas/master-key.p12`, password `dev-master-password`. Read only to move its keys under Vault | `CAAS_MASTER_KEYSTORE` and `CAAS_MASTER_KEYSTORE_PASSWORD` |
| Demo data | `demo-orders` (2 keys) and `trading-partner` (9 keys), created at startup if the database has no applications | None |

The database settings don't depend on the profile: `POSTGRES_HOST` (default `localhost`), `POSTGRES_PORT` (`5437`), and `POSTGRES_DB`, `POSTGRES_USER` and `POSTGRES_PASSWORD` (all `caas`).

The demo keys mix encryption, HMAC and key-wrapping keys across DEV, SIT, UAT and PROD, dated over the last six weeks, with one rotated pair and one disabled key. They're real keys, wrapped by the master key, so they work. `trading-partner` has a fixed API key, `caas_dev-demo-key`. In Swagger UI, **Authorize** with it and call `encrypt` with any Active key of `trading-partner`, or list its keys:

```bash
curl -s -H 'X-API-Key: caas_dev-demo-key' http://localhost:8080/api/v1/keys
```

If the database already has applications, nothing is created and the log says "Demo data skipped".

The demo data stays in the database when you later start the server without the `dev` profile. That server refuses `caas_dev-demo-key`, because the key is public, so nobody can open trading-partner with it.

> **The dev secrets are public.** `dev-admin-key`, `caas_dev-demo-key`, the Vault logins and `dev-master-password` are written in this repository. That's why the dev profile sets `server.address` to `127.0.0.1`, and why Vault listens on 127.0.0.1 too: only programs on this machine can reach them. Don't override it with `--server.address` or `SERVER_ADDRESS` while the dev profile is on. Without the profile, the server listens on every interface and its Vault login comes from the environment.

> **Keep Vault's data safe.** Every key in the database is wrapped by `caas-master`, which exists only in Vault. Vault keeps its data in the Docker volume `learning-crypto_caas-vault-data`, and its unseal key and root token in `learning-crypto_caas-vault-init`. Losing either makes every key unreadable, and with them everything they encrypted. `docker compose down -v` deletes both.

## Where does Vault come in?

Vault holds the server's two secrets. Postgres keeps everything else, and none of it can be used without Vault.

- ***The master key is a Transit key, `caas-master`.*** The server sends a key's material to Vault, which encrypts it with AES-256-GCM and sends back `vault:v1:…`. Postgres stores that text in `wrapped_material`, and `vault-transit:caas-master` in `master_key_alias`. The master key can't be exported, not even with Vault's root token.
- ***The admin API key is in Vault's key-value store,*** at `secret/caas/server`. The server reads it once, at startup. If you change it there, restart the server and give the console the new key too.
- ***The server signs in with AppRole.*** Its policy lets it encrypt, decrypt and rewrap with `caas-master`, and read `secret/caas/server`. It can't read, rotate or export the master key. When its token expires or is revoked, it signs in again.
- ***`vault/init.sh` sets Vault up.*** `docker-compose.yml` runs it in the `vault-init` container on every `up`. The first time, it initialises Vault with a single unseal key. After that, it unseals Vault and adds anything missing. It keeps what's already there, such as a changed admin key or password, except the two policies and caas-server's AppRole role, which it writes back as the script has them.
- ***The web UI is at http://127.0.0.1:8200/ui.*** Sign in with the method **Username**, user `admin` and password `admin`. Under **transit**, `caas-master` shows the master key's versions and has **Rotate**. Under **secret**, `caas/server` holds the admin key.
- ***The UI follows your desktop's dark mode.*** Vault 2.2.2 Community hides the **Appearance** switch that Enterprise has. For a light UI, paste this into the browser console (F12) on the Vault tab:
  ```js
  localStorage.setItem("vault:prefs:theme", JSON.stringify("light")); location.reload();
  ```
  The browser keeps it for that address only: `localhost` and `127.0.0.1` count as two sites. Firefox asks you to type `allow pasting` first. `localStorage.removeItem("vault:prefs:theme")` goes back to following the desktop.
- ***The audit log records every request,*** with secrets replaced by HMACs: `docker exec caas-vault cat /vault/logs/audit.log`.
- ***The root token stays in its volume.*** If you need it: `docker run --rm --user root --entrypoint cat -v learning-crypto_caas-vault-init:/init hashicorp/vault:2.2.2 /init/root-token`.

At every start, the server brings the stored keys up to date:

- ***Keys from before Vault move on the first start.*** Keys wrapped by `~/.caas/master-key.p12` are unwrapped with it and wrapped by Vault, and the log says "Moved 11 keys from the master key in … to Vault". From then on the server doesn't need the file. The move is one way: a server from before Vault can't read the moved keys.
- ***After a rotation, keys move to the new version.*** Older versions keep decrypting. On the next start the server rewraps every key with the newest version, inside Vault, and logs "Rewrapped 11 keys with version 2 of the Vault master key". A key's `updated_at` doesn't change.
- ***Without Vault the server doesn't start.*** It says "cannot reach Vault at http://127.0.0.1:8200" when Vault is down, and "Vault is sealed" after Vault has restarted. `docker compose up -d` unseals it.

> On one machine this is hardly safer than the PKCS12 file was, because the unseal key sits in a Docker volume next to Vault's data. What it shows is the architecture: a master key that can't leave its store, a policy for each client, an audit log, and rotation without the application re-encrypting anything. Real deployments unseal Vault automatically, through a cloud KMS or an HSM.

## How do I run the tests?

```bash
mvn -pl caas-server -am verify
```

The tests start their own PostgreSQL and Vault with Testcontainers, so Docker must be running. The test Vault is set up by the same `vault/config/vault.hcl` and `vault/init.sh` as the compose one, so a permission missing from the script fails the tests. They don't use the compose database or Vault.
