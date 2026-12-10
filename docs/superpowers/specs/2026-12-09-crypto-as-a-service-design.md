# Crypto-as-a-Service (CaaS): design

- **Date:** 2026-12-09
- **Status:** approved by the owner. §5.4 revised on 2026-12-10, when the owner asked for JWE-style tokens
- **Labels used below:** **(decided)** means the owner decided it during brainstorming. **(call)** means the
  designer chose it and it is open to change; it is not something the owner agreed to.

## 1. Intent

Other services should be able to encrypt, decrypt, sign, verify, hash and handle data keys without ever holding
a key themselves. They call one service, **crypto-as-a-service (CaaS)** **(decided)**, over a REST API and name
keys by alias. People manage the keys (register calling applications, create keys, rotate them, disable them)
from a web console **(decided)**. The same REST API serves the console and the other services **(decided)**.
Swagger UI documents the API and lets people try it **(decided)**.

CaaS sits on top of this repository's crypto library. It composes the existing classes, which are already
checked against official test vectors, and adds **no new cryptography** **(call)**. Because it lives in
`learning-crypto`, it is also a teaching piece: the envelope-encryption flow that README §10.2 draws becomes a
running service, and every operation maps to a library class.

The console is modelled on a key-inventory portal the owner uses: two tabs, **Details** and **Key inventory**;
a key table with alias, format, status, usage, profile, effective date, expiry date, environment and
updated-at; a **Request new key** button; and filters **(decided)**. Only the layout is borrowed. Profile names,
identifiers and branding from that portal are not copied **(call)**.

## 2. Goals, non-goals, anti-goals

### Goals

1. Services call `encrypt`, `decrypt`, `sign`, `verify` (HMAC), `hash`, `datakey` (create a DEK),
   `datakey/decrypt` (decrypt a DEK) over REST with their own API key and never see key material.
   The only exception is the plaintext DEK that `datakey` returns, which is the point of envelope encryption
   **(decided: operations; call: API key)**.
2. Operators register applications and create, rotate, disable and enable keys from the Thymeleaf console
   **(decided)**.
3. **Rotation with a grace period** **(decided)**: rotating a key creates a **new alias**. The old alias can still
   decrypt (and verify, and unwrap) **until its own expiry date**. After that only the new alias works, so
   several aliases exist side by side.
4. Data lives in **PostgreSQL** **(decided)**.
5. Swagger UI for the whole API **(decided)**.

### What success looks like

Using only Swagger UI and the console:

1. register an application;
2. create an AES-256-GCM key;
3. encrypt with the application's API key;
4. rotate the key in the console;
5. see the old ciphertext still decrypt during grace;
6. see the old alias refuse to encrypt, with an error that names the new alias;
7. move the old ciphertext to the new key with `reencrypt`;
8. see the old alias refuse everything after its expiry.

Automated tests cover the same story, using a fake clock for step 8.

### Non-goals (for this version)

- A real HSM or cloud KMS. The master key in a PKCS12 file (§5.7) stands in for one.
- Automatic, scheduled rotation. Rotation is manual, from the console or the API **(decided: "from UI")**.
- Login or SSO for the console, and roles beyond "admin key" and "application key". The console is a local
  tool: bind it to localhost **(call)**.
- Asymmetric cryptography (RSA, ECDSA, Ed25519). Here "sign/verify" means HMAC **(decided)**.
- Crypto operations in the console. The console manages keys; Swagger UI is where people try `encrypt` and the
  rest **(call)**.
- Password hashing as a service, an audit log, bring-your-own-key import, master-key rotation, rotating
  application API keys, editing or deleting applications, deleting keys, high availability **(call)**.

### Anti-goals (failure even if it technically works)

- Any API response or log line containing key material, a plaintext, or a full API key. The one exception is
  the plaintext DEK returned by `datakey`.
- Offering broken or legacy algorithms (ECB, CBC, RC4, DES, 3DES, Blowfish; MD5 or SHA-1 for hashing).
- Data under an old key becoming unreadable *without warning*. The console must make Grace, expiry dates and
  "Rotation due" obvious.
- `crypto-core` picking up Spring or any other new dependency, or changing behaviour.
- The admin API key reaching a browser.
- Copying identifiers or branding from the portal the console is modelled on.

## 3. Constraints

- Java 27, Maven 3.9+. Spring Boot **4.1.2** (the version the owner's other projects use; cached in
  `~/.m2`). Thymeleaf, springdoc-openapi 3.x, Flyway, PostgreSQL JDBC driver, Testcontainers 2.x. All are in
  the local Maven cache.
- **No private parent POM.** The library's pom says it is standalone on purpose so it builds anywhere,
  including CI. The new modules take Spring Boot from the public BOM, not from the owner's `super-pom`.
- `crypto-core` keeps its exact dependency versions (Bouncy Castle 1.87, JUnit 6.1.3, AssertJ 3.27.7). Spring
  Boot's dependency management must not leak into it.
- CI stays `mvn -B verify` on Temurin 27. Testcontainers needs Docker, which GitHub's `ubuntu-latest` has.
- Local Postgres runs in Docker Compose. Docker is installed and running on the dev machine.
- **Before the module move:** the working tree has a large uncommitted refactor (around 50 files: the move to
  `hash/keyed`, `hash/nonkeyed`, `hash/password` plus new algorithms). It must be committed by the owner first,
  so the move does not tangle with it.

## 4. Approaches considered

| # | Approach | Trade-offs | Outcome |
|---|----------|------------|---------|
| 1 | **Two apps in one Maven multi-module build:** `crypto-core` (today's library, moved), `caas-server` (REST + Swagger + Postgres), `caas-console` (Thymeleaf; calls the server's REST API from its own server side) | Matches the owner's architecture: a backend, a frontend, and a REST API used by both the UI and other services. The console is just another API client, and the admin key stays on its server. One `mvn verify` builds everything. Costs: the library files move into `crypto-core/`, and two processes run locally | **Chosen by the owner** |
| 2 | One app with REST, Swagger and Thymeleaf together; the pages call the API from browser JavaScript | One process. But admin credentials reach the browser (so it needs a login), Thymeleaf becomes a shell for JS, and the frontend and backend can't be deployed separately | Rejected |
| 3 | Two apps in a new repository on the owner's `super-pom`, depending on the installed library | No file moves. But every library change needs `mvn install` first, CI needs the private parent chain, and the work is split across two repositories | Rejected |

## 5. Design

### 5.1 Modules and build **(decided: approach 1; details are calls)**

```
learning-crypto/                 root pom: packaging pom, modules, shared properties, enforcer
├── crypto-core/                 today's src/ moved as-is (git mv); same packages, same tests, Spring-free
├── caas-server/                 Spring Boot app :8080: REST API, Swagger UI, Postgres via Flyway + JDBC
├── caas-console/                Spring Boot app :8081: Thymeleaf; calls caas-server over HTTP (RestClient)
├── docker-compose.yml           Postgres for local runs
└── docs/superpowers/specs/      this document
```

- Maven coordinates: the root keeps `com.org.learning:learning-crypto` (now the parent) and the library becomes
  `com.org.learning:crypto-core`. Nothing else depends on the old jar coordinates. As of 2026-12-09, no other
  project under `~/projects` references them and they are not installed in `~/.m2`.
- `caas-server` depends on `crypto-core`. `caas-console` depends on neither; it only speaks HTTP to the server.
- `CryptoTour` and the exec plugin move with the library. The tour command becomes
  `mvn -q -pl crypto-core compile exec:java`.
- Persistence uses Spring JDBC (`JdbcClient`) and Flyway, not JPA, matching the owner's `learning-totp`
  **(call)**. Application code uses records and no Lombok, matching the library **(call)**.

### 5.2 Domain **(call unless marked)**

**Application**: one calling service.
- Fields: `id` (UUID), `name` (unique), `owner`, `description`, `createdAt`, `updatedAt`.
- Its **API key** has the form `caas_<base64url of 32 random bytes>`. It is shown once, at registration.
  CaaS stores only its SHA-256 hex digest (computed with the library's `Sha2.SHA_256`) and a short display
  prefix. A fast hash is fine here because the key is 256 random bits, not a password.

**Key**: one row in the key inventory.

| Field | Meaning |
|-------|---------|
| `alias` | Generated as a UTC timestamp `yyyyMMddHHmmssSSS` (17 digits), like the portal. Unique; on a collision, bump and retry |
| `applicationId` | The owning application. A key belongs to exactly one application |
| `profile` | One format + usage pair (table below) |
| `environment` | **DEV, SIT, UAT, PROD** **(decided)**. A label with a filter; it gates nothing, and one deployment holds all four |
| `description` | Optional free text |
| `effectiveAt` | When it was created. No future-dated keys |
| `expiresAt` | `effectiveAt` + validity |
| `validityYears` | **1 or 2**, chosen at creation (the portal shows both) |
| `disabled` | Set by an operator, cleared by enable |
| `rotatedFrom`, `rotatedTo`, `rotatedAt` | The rotation chain |
| wrapped key material, `masterKeyAlias` | See §5.7 |
| `createdAt`, `updatedAt` | `updatedAt` changes on create, rotate, disable and enable, not on use |

**Profiles.** Only safe algorithms are offered:

| Profile | Format (UI) | Usage (UI) | Algorithm | Library class |
|---------|-------------|------------|-----------|---------------|
| `AES128-GCM` | AES 128 | Encrypt, Decrypt | AES-128-GCM | `AesGcm` |
| `AES256-GCM` | AES 256 | Encrypt, Decrypt | AES-256-GCM | `AesGcm` |
| `CHACHA20-POLY1305` | ChaCha20 256 | Encrypt, Decrypt | ChaCha20-Poly1305 | `ChaCha20Poly1305` |
| `HMAC-SHA256` | HMAC 256 | Sign, Verify | HmacSHA256 | `Hmac` |
| `HMAC-SHA384` | HMAC 384 | Sign, Verify | HmacSHA384 | `Hmac` |
| `HMAC-SHA512` | HMAC 512 | Sign, Verify | HmacSHA512 | `Hmac` |
| `AES256-KW` | AES 256 | Wrap key, Unwrap key | AES Key Wrap, RFC 3394 | `AesKeyWrap` |

Key material comes from the library's CSPRNG helpers (`Bytes.random`, `Hmac.newKey`, `AesKeys.generate`). HMAC
keys are as long as the hash output, as the library recommends.

**Hash algorithms** (no key): `SHA-256`, `SHA-384`, `SHA-512`, `SHA3-256`, `SHA3-512`, `BLAKE2b-512`,
`BLAKE3-256`, from `Sha2`, `Sha3`, `Blake2b` and `Blake3`.

### 5.3 Key lifecycle and rotation **(decided: new alias on rotation, grace until the old key's expiry, rotation from the UI; mechanics are calls)**

Status is **computed** from the row and the current time, never stored, so no scheduler is needed. A
`java.time.Clock` bean is injected so tests can move time. Checks run in this order:

1. **Expired**: `now >= expiresAt`. Refuses everything, for good.
2. **Disabled**: the operator's emergency stop. Refuses everything until enabled. Enabling never revives an
   expired key.
3. **Grace**: the key has been rotated (`rotatedTo` set). Decrypt, verify and unwrap only.
4. **Active**: every operation its usage allows.

**Rotation due** is a flag shown on Active keys with 90 days or fewer to expiry, leaving time to move data
before the key dies.

| Status | encrypt / sign / `datakey` | decrypt / verify / `datakey/decrypt` | as source of `reencrypt` / `rewrap` | as target |
|--------|------|------|------|------|
| Active | yes | yes | yes | yes |
| Grace | **no**: `KEY_ROTATED`, and the error names the new alias | yes | yes | no |
| Expired | no | no | no | no |
| Disabled | no | no | no | no |

**Rotate** applies to Active keys only. In one transaction it:
- creates a new key with the same application, profile and environment, `effectiveAt = now`, and validity
  taken from the request (default: the old key's);
- sets the old key's `rotatedTo` and `rotatedAt`, and the new key's `rotatedFrom`.

The old key's `expiresAt` is **not** changed: its grace runs until the date it already had. A key can be
rotated only once. A second, concurrent rotation must fail cleanly, for example with a conditional update on
`rotatedTo IS NULL`.

**The consequence the owner should know:** data still encrypted under a key on that key's expiry day can never
be decrypted again. So CaaS offers `reencrypt` and `datakey/rewrap`, which move data to the newest key
*without the plaintext leaving CaaS*. The console makes the grace end date prominent. When no target alias is
given, these calls follow the `rotatedTo` chain to its Active end, because a chain like A → B → C is possible.
An explicit target must belong to the same application, be Active and have the same usage (Encrypt/Decrypt
for `reencrypt`, Wrap/Unwrap for `rewrap`). Its profile may differ, so data can move from AES-128-GCM to
AES-256-GCM, for example **(call)**.

### 5.4 Tokens: ciphertexts, signatures, encrypted DEKs **(decided 2026-12-10: unsigned JWE-style `header.payload`; details are calls)**

Every output a caller must hand back later is a compact, JWE-style token in two parts, both base64url without
padding **(decided)**:

```
<header>.<payload>
eyJ2IjoxLCJhbGciOiJBRVMyNTYtR0NNIiwia2lkIjoiMjAyNjEyMDkxNzEwNTA4NDcifQ.<payload>
header decoded: {"v":1,"alg":"AES256-GCM","kid":"20261209171050847"}
```

- **Header:** a small JSON object holding the format version (`v`), the key's profile (`alg`) and the key alias
  (`kid`). It tells CaaS everything it needs to decrypt the payload, and it holds nothing secret **(decided:
  the header carries the decryption information; call: the fields)**.
- **Payload:** encrypted **(decided)**. For an AEAD it is the library's message, `nonce ‖ ciphertext ‖ tag`. The
  nonce stays in the payload rather than the header because crypto-core's AEAD classes choose the nonce inside
  `encrypt` **(call)**. For HMAC the payload is the tag, and for an encrypted DEK it is the AES-KW output: every
  token has the same shape **(call)**.
- Decrypt, verify and unwrap read `kid` from the header, so callers never track which key was used. After a
  rotation, an old token keeps decrypting for as long as CaaS holds its key and §5.3 allows: until the old key's
  own expiry.
- The header is unsigned, as the owner asked, but for AEADs it is still protected: the encoded header segment,
  exactly as sent, is the associated data (as RFC 7516 §5.1 does), followed by any caller AAD, length-prefixed so
  the split is unambiguous. Any change to the header fails the tag.
- The header never chooses the key or the algorithm. CaaS loads the key by `kid`, takes the algorithm from the
  key's stored profile, and rejects a header whose `alg` differs. It accepts only the canonical header it writes
  itself: no unknown or duplicate fields, no reordering, and a size cap.
- The per-application rule still holds: a caller can use only tokens whose `kid` belongs to its own application.
- In Java the token is a record of the two Strings, `CaasToken(header, payload)` **(decided)**.
- The format is JWE-inspired, not a standard JWE (compact JWE has five parts), so JOSE libraries can't read it.

### 5.5 REST API **(decided: the operations; call: paths and shapes)**

All binary fields are **standard base64**. Timestamps are ISO-8601 UTC. Requests are capped at 1 MiB of
payload, with no streaming **(call)**.

**Crypto API**, used by services and authenticated with an application API key. The alias must belong to the
caller; another application's alias answers 404, so its existence isn't leaked.

| Method and path | Body | Result |
|-----------------|------|--------|
| `POST /api/v1/crypto/encrypt` | `keyAlias`, `plaintext`, `aad?` | `keyAlias`, `ciphertext` (token) |
| `POST /api/v1/crypto/decrypt` | `ciphertext`, `aad?` | `keyAlias`, `plaintext` |
| `POST /api/v1/crypto/reencrypt` | `ciphertext`, `aad?`, `targetKeyAlias?` | `keyAlias`, `ciphertext` |
| `POST /api/v1/crypto/sign` | `keyAlias`, `message` | `keyAlias`, `signature` (token) |
| `POST /api/v1/crypto/verify` | `message`, `signature` | `keyAlias`, `valid` (a mismatch is `valid: false`, not an error) |
| `POST /api/v1/crypto/datakey` | `keyAlias` (an `AES256-KW` key), `keyBits` (128 or 256; default 256) | `keyAlias`, `plaintextKey`, `encryptedKey` (token) |
| `POST /api/v1/crypto/datakey/decrypt` | `encryptedKey` | `keyAlias`, `plaintextKey` |
| `POST /api/v1/crypto/datakey/rewrap` | `encryptedKey`, `targetKeyAlias?` | `keyAlias`, `encryptedKey` |
| `POST /api/v1/crypto/hash` | `algorithm`, `data` | `algorithm`, `digest` (hex) |
| `GET /api/v1/keys` and `GET /api/v1/keys/{alias}` | | the caller's own keys, including status and `rotatedTo`, so a service can find its new alias |

**Admin API**, used by the console and authenticated with the admin API key:

| Method and path | Purpose |
|-----------------|---------|
| `POST /api/v1/admin/apps` | Register an application (`name`, `owner`, `description?`). Returns it with the **API key, once** |
| `GET /api/v1/admin/apps` | List applications, each with key counts by status |
| `GET /api/v1/admin/apps/{appId}` | One application: details, key counts, API key prefix |
| `POST /api/v1/admin/apps/{appId}/keys` | Create a key (`profile`, `environment`, `validityYears`, `description?`) |
| `GET /api/v1/admin/apps/{appId}/keys?environment=&status=&profile=` | Key inventory, newest `updatedAt` first |
| `GET /api/v1/admin/keys/{alias}` | One key, including its rotation chain |
| `POST /api/v1/admin/keys/{alias}/rotate` | Rotate (`validityYears?`). Returns the new key |
| `POST /api/v1/admin/keys/{alias}/disable` and `/enable` | Emergency stop and undo |

**Key JSON**, shared by both APIs: `alias`, `applicationId`, `profile`, `format` (`"AES 256"`), `usage`
(`["ENCRYPT","DECRYPT"]`), `status`, `rotationDue`, `environment`, `description`, `effectiveAt`, `expiresAt`,
`rotatedFrom`, `rotatedTo`, `rotatedAt`, `createdAt`, `updatedAt`. Key material never appears.

### 5.6 Authentication **(call; the owner did not object when it was proposed)**

- One header, `X-API-Key`.
- `/api/v1/crypto/**` and `/api/v1/keys/**` accept **application keys only**.
- `/api/v1/admin/**` accepts **the admin key only**.
- The admin key comes from configuration (`CAAS_ADMIN_API_KEY`). The `dev` profile of both apps has a dev
  default. Outside `dev`, startup fails if it is missing.
- The console holds the admin key server-side and sends it on every call to the server.
- Swagger UI and the OpenAPI document are public; their "Authorize" button takes the key.
- Whether this is built with Spring Security or a plain filter is left to the builder.

### 5.7 Key storage and the master key **(call)**

- Every key's material is stored in Postgres **wrapped** under a **master key**, with `AesKeyWrap.wrap`.
  Every material length used (16, 32, 48 or 64 bytes) suits RFC 3394. A database dump alone is useless.
- The master key is AES-256 in a PKCS12 file, loaded with the library's `SecretKeyStore`. Path, store password
  and alias come from configuration (`caas.master-key.*`, with environment variables outside dev). The default
  path is `~/.caas/master-key.p12`, outside the repository, so it can't be committed.
- With `caas.master-key.create-if-missing=true` (dev default only), a missing file is created with
  `AesKeys.generate(256)` and `SecretKeyStore.save`.
- `masterKeyAlias` is stored on each key so the master key can be rotated later (a non-goal now).
- Unwrapping happens per request. Any caching is the builder's choice, but it must not outlive a disable or an
  expiry.
- The README must warn that **losing the master-key file loses every key**.

### 5.8 Database **(decided: Postgres; details are calls)**

- `docker-compose.yml` at the root runs `postgres:19`, matching `learning-totp`, on host port **5434**. That
  avoids `learning-totp`'s 5433. Dev database, user and password are all `caas`.
- Flyway migrations live in `caas-server`. Two tables: `application` and `crypto_key`. Columns follow §5.2,
  using `timestamptz` and `bytea` for wrapped material, with a check constraint on `environment` and
  self-references for `rotated_from` and `rotated_to`.

### 5.9 Console (Thymeleaf) **(decided: the two tabs, the inventory table, Request new key, rotation from the UI; screens beyond that are calls)**

Pages are server-rendered and use Post/Redirect/Get, with flash messages for success and server errors. Only a
little JavaScript is needed, such as a copy-to-clipboard button. There are no external CDNs; the stylesheet is
self-contained.

1. **Applications** (`/`): a table (name, owner, key counts, created) and **Register application**. After
   registering, a page shows the API key **once** with a copy button and a "you can't see this again" warning.
2. **Application page**, with two tabs as separate URLs:
   - **Details**: name, owner, description, created, API-key prefix, key counts (Active, Grace, Expired,
     Disabled, Rotation due), a link to Swagger UI, and a short `curl` example of calling `encrypt`.
   - **Key inventory**: titled "Key inventory", with **Filters ▾** (environment, status, profile) and
     **Request new key** (profile, environment, validity of 1 or 2 years, description). Table columns: Key
     alias (link), Key format, Status, Key usage, Key profile, Effective date, Expiry date, Environment,
     Updated at (newest first). Badges show "Rotation due", and Grace rows show "Grace → <new alias>".
3. **Key detail**: all fields, the rotation chain as links, days to expiry, and the actions **Rotate** (a
   confirmation that spells out the consequence: "a new alias becomes Active; this one decrypts only until
   <expiry>; re-encrypt before then"; plus validity) and **Disable** / **Enable**.

The look follows the screenshot layout: a light page, tabs with an accent underline, a pill-shaped primary
button, accent-coloured alias links, and dates printed as `09 DEC 2026`. Colours are generic, not the portal's.

### 5.10 Swagger / OpenAPI **(decided: Swagger UI; details are calls)**

- springdoc on `caas-server`, serving `/swagger-ui.html` and `/v3/api-docs`.
- Two groups, **crypto** (for services) and **admin** (for the console), with the `X-API-Key` security scheme.
- Request examples with ready-to-use base64 (for example `"aGVsbG8="` for `hello`).

### 5.11 Errors **(call)**

All errors use RFC 9457 `application/problem+json`, with a stable `code` field:

| Code | HTTP status |
|------|-------------|
| `UNAUTHORIZED` | 401 |
| `KEY_NOT_FOUND` | 404 (also for another application's key) |
| `WRONG_KEY_USAGE` | 400 |
| `KEY_ROTATED` | 409, with `replacementAlias` |
| `KEY_EXPIRED` | 409 |
| `KEY_DISABLED` | 409 |
| `DECRYPTION_FAILED` | 422 (tampered token, wrong AAD, wrong key) |
| `INVALID_REQUEST` | 400 |
| `CONFLICT` | 409 (duplicate application name, a key that was already rotated, or a rotation that lost a race) |

Messages never include plaintext or key material.

### 5.12 Testing **(call)**

- **crypto-core:** today's tests pass unchanged after the move.
- **caas-server unit tests:** status rules and their order, with a fixed clock, including the boundary at
  `expiresAt`; the token codec; and profile-to-library mapping.
- **caas-server integration tests** (Testcontainers Postgres): every endpoint's happy path, plus
  - another application's alias (404) and wrong usage;
  - admin and application key separation;
  - the full success story from §2: rotation, then grace, then the clock moved past expiry; `reencrypt` and
    `rewrap` along a chain;
  - concurrent rotation;
  - an assertion that no response contains key material.
- **caas-console:** controller tests against a stubbed server client. They render both tabs, the table, the
  forms and the rotate confirmation, and show a server problem as a flash message.

### 5.13 README and running it **(call)**

- A new README section for CaaS, matching the existing heading style. The heading icons in
  `images/icons/heading/README/` are plain SVGs, a rounded rectangle with text, so a new one copies that
  pattern. It covers:
  - what CaaS is;
  - an architecture diagram (Mermaid, like the rest of the README);
  - the API table;
  - rotation and grace, with the "re-encrypt before expiry" warning and the master-key warning;
  - how to run it.
- Update the Quick start (the tour command, test counts) and the Project structure tree.
- The run steps:
  1. `docker compose up -d`
  2. start `caas-server`, then `caas-console`; the builder picks the exact Maven commands
  3. open `http://localhost:8081` for the console and `http://localhost:8080/swagger-ui.html` for Swagger

## 6. Left to the builder

- Package names, and class layout inside the apps.
- Spring Security versus a plain filter for API keys.
- Exact AAD encoding for the token header, as long as it is unambiguous.
- How Spring Boot's dependency management reaches the two apps without touching `crypto-core`, for example a
  BOM import in each app's pom.
- Exact Maven run commands, CSS details, sortable columns, and whether Expired keys show by default.
- Any caching of unwrapped keys, within the rule in §5.7.
- The time zone the console prints dates in. The API is always UTC.
- Pagination of lists, if it is wanted at all.
