# caas-server

Crypto as a service: a Spring Boot REST API that encrypts, signs, makes data keys and hashes for registered applications. Each application calls it with its own API key and names keys by alias. The keys never leave the server: they live in PostgreSQL, wrapped under a master key that sits in a PKCS12 file outside the repository.

Ciphertexts and encrypted data keys are JWE tokens that name their key in the header, so they still decrypt after a key rotation. The main README explains the format: [How can a ciphertext carry everything needed to decrypt it?](../README.md#self-describing-ciphertext)

## What does it do?

Every call sends a key in the `X-API-Key` header. An application uses its own API key for `/api/v1/crypto/**` and `/api/v1/keys/**`, and the admin key is for `/api/v1/admin/**`.

| Endpoint | Key | What it does |
|---|---|---|
| `POST /api/v1/crypto/encrypt` | application | Encrypts `plaintext` under `keyAlias` and returns a JWE ciphertext |
| `POST /api/v1/crypto/decrypt` | application | Opens a JWE ciphertext. The key comes from the token's `kid` |
| `POST /api/v1/crypto/reencrypt` | application | Re-encrypts a ciphertext, for example after a rotation, without returning the plaintext |
| `POST /api/v1/crypto/sign`, `/verify` | application | An HMAC signature as a detached JWS, and its check |
| `POST /api/v1/crypto/datakey` | application | A fresh data key, both in plaintext and wrapped as a JWE (`typ` `caas-dek`) |
| `POST /api/v1/crypto/datakey/decrypt`, `/rewrap` | application | Unwraps a data key, or wraps it again under another key |
| `POST /api/v1/crypto/hash` | application | The digest of `data` with the named `algorithm` |
| `POST /api/v1/crypto/decode` | application | The five parts of a JWE, decoded. Uses no key |
| `GET /api/v1/keys`, `/api/v1/keys/{alias}` | application | The caller's own keys, with their status and `rotatedTo` |
| `POST`, `GET /api/v1/admin/apps` and `GET /api/v1/admin/apps/{appId}` | admin | Registers an application (its API key is shown once), lists them, reads one |
| `POST`, `GET /api/v1/admin/apps/{appId}/keys` | admin | Creates a key, and lists an application's keys |
| `GET /api/v1/admin/keys/{alias}` | admin | One key and its rotation chain |
| `POST /api/v1/admin/keys/{alias}/rotate`, `/disable`, `/enable` | admin | Rotates a key, and the emergency stop and its undo |

Swagger UI at http://localhost:8080/swagger-ui.html documents both groups, crypto and admin. [caas-console](../caas-console/README.md) is the web UI for the admin endpoints.

## How do I start it?

You need JDK 27, Maven 3.9 and Docker.

1. Start PostgreSQL from the repository root. It listens on 127.0.0.1, port 5437, so other machines can't reach it:

   ```bash
   docker compose up -d
   ```

2. Start the server with the `dev` profile:
   - **IntelliJ:** in the run configuration of `CaasServerApplication`, set **Active profiles** to `dev`, or add the environment variable `SPRING_PROFILES_ACTIVE=dev`.
   - **Command line,** from the repository root:

     ```bash
     mvn -q -pl caas-server -am package -DskipTests
     java -jar caas-server/target/caas-server.jar --spring.profiles.active=dev
     ```

3. Check it. The startup banner shows the address and port, the database, the master key file and the profile. Then call the admin API with the dev admin key. On a fresh dev database it lists the two demo applications:

   ```bash
   curl -s -H 'X-API-Key: dev-admin-key' http://localhost:8080/api/v1/admin/apps
   ```

Without the `dev` profile, startup stops with "must not be blank" for `caas.adminApiKey` and `caas.masterKey.keystorePassword`. That's deliberate: outside dev, both secrets must come from the environment.

## What does the `dev` profile set?

| Setting | With `dev` | Without it |
|---|---|---|
| Listens on (`server.address`) | `127.0.0.1` only | Every network interface |
| Admin key (`caas.admin-api-key`) | `dev-admin-key` | `CAAS_ADMIN_API_KEY`, required |
| Master key password | `dev-master-password` | `CAAS_MASTER_KEYSTORE_PASSWORD`, required |
| Master key file | Created on first start at `~/.caas/master-key.p12` | `CAAS_MASTER_KEYSTORE` (default `~/.caas/master-key.p12`). It must already exist |
| Demo data | `demo-orders` (2 keys) and `trading-partner` (9 keys), created at startup if the database has no applications | None |

The database settings don't depend on the profile: `POSTGRES_HOST` (default `localhost`), `POSTGRES_PORT` (`5437`), and `POSTGRES_DB`, `POSTGRES_USER` and `POSTGRES_PASSWORD` (all `caas`).

The demo keys mix encryption, HMAC and key-wrapping keys across DEV, SIT, UAT and PROD, dated over the last six weeks, with one rotated pair and one disabled key. They're real keys, wrapped by the master key, so they work. `trading-partner` has a fixed API key, `caas_dev-demo-key`. In Swagger UI, **Authorize** with it and call `encrypt` with any Active key of `trading-partner`, or list its keys:

```bash
curl -s -H 'X-API-Key: caas_dev-demo-key' http://localhost:8080/api/v1/keys
```

If the database already has applications, nothing is created and the log says "Demo data skipped".

> **The dev secrets are public.** `dev-admin-key`, `caas_dev-demo-key` and `dev-master-password` are written in this repository. That's why the dev profile sets `server.address` to `127.0.0.1`: only programs on this machine can reach the server. Don't override it with `--server.address` or `SERVER_ADDRESS` while the dev profile is on. Without the profile, the server listens on every interface and its secrets come from the environment.

> **Keep the master key file safe.** Every key in the database is wrapped under it. Losing the file or its password makes all of them unreadable, and with them everything they encrypted.

## How do I run the tests?

```bash
mvn -pl caas-server -am verify
```

The tests start their own PostgreSQL with Testcontainers, so Docker must be running. They don't use the compose database.
