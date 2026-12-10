# Crypto-as-a-Service (CaaS) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn `learning-crypto` into a multi-module build with two Spring Boot apps. `caas-server` offers REST, Swagger and Postgres. `caas-console` is a Thymeleaf UI that manages applications, keys and rotation through the server's REST API.

**Architecture:** `crypto-core` is today's library, moved unchanged. `caas-server` puts crypto-core classes behind a REST API. It stores applications and keys in Postgres (JdbcClient + Flyway), with key material wrapped under a master key from a PKCS12 file. It enforces key status, which is computed from dates on every request. `caas-console` is a separate Boot app: it renders Thymeleaf pages on the server and calls the server's admin API through `RestClient`, holding the admin key server-side.

**Tech Stack:** Java 27, Maven 3.9, Spring Boot 4.1.2 (webmvc, validation, jdbc, Flyway, Thymeleaf, restclient), springdoc-openapi 3.2.0, Nimbus JOSE+JWT (test scope, proves the tokens are standard), PostgreSQL (`postgres:19` in Compose, `postgres:18-alpine` in tests), Testcontainers 2.0.5, JUnit and AssertJ.

**Spec:** `docs/superpowers/specs/2026-12-09-crypto-as-a-service-design.md`

## Global Constraints

- **Toolchain:** Java 27 (`maven.compiler.release` 27) and Maven ≥ 3.9. The enforcer rules stay as they are today.
- **No private parent POM.** Spring Boot 4.1.2 reaches only `caas-server` and `caas-console`. Each of those poms imports, in its own `<dependencyManagement>`, first `org.testcontainers:testcontainers-bom:2.0.5` and then `org.springframework.boot:spring-boot-dependencies:4.1.2`. The root pom has no `<dependencyManagement>`.
- **crypto-core stays as it is:** Bouncy Castle 1.87, JUnit 6.1.3 (`junit-bom`), AssertJ 3.27.7. It gains no dependency, and its code and tests don't change.
- **No new cryptography in the apps.** Every primitive comes from crypto-core: `AesGcm`, `Hmac`, `AesKeyWrap`, `Sha2`, `Sha3`, `Blake2b`, `Blake3`, `Bytes`, `AesKeys`, `SecretKeyStore`.
- **Compiler settings:** `-Xlint:all,-processing`, `showWarnings`, and `<parameters>true</parameters>`. Spring needs parameter names, and there is no starter parent to switch that on.
- **Code style:** records, no Lombok. JdbcClient + Flyway, no JPA. Packages are `com.org.learning.caas.server` and `com.org.learning.caas.console`.
- **Ports:** the server on 8080. The console on 8081, bound to `127.0.0.1`. Compose Postgres on host port 5437 (other projects on the dev machine use 5432 to 5436), with database, user and password all `caas`.
- **Auth:** header `X-API-Key`. The admin key comes from property `caas.admin-api-key` (environment variable `CAAS_ADMIN_API_KEY`). The `dev` profile value is `dev-admin-key`.
- **Tokens (spec §5.4, revised 2026-12-10):** ciphertexts and encrypted data keys are JWE Compact Serialization (RFC 7516): five base64url segments without padding, `alg` A256KW or A128KW (crypto-core `AesKeyWrap`) and `enc` A256GCM (crypto-core `AesGcm`) under a fresh 256-bit CEK per token. The header is exactly `{"alg","enc","kid","typ"}`, with `typ` `caas-ciphertext` or `caas-dek`. Signatures are detached JWS (RFC 7515 Appendix F) with `alg` HS256, HS384 or HS512 and `typ` `caas-sig`. An alias is 17 digits, `yyyyMMddHHmmssSSS` in UTC.
- **Binary fields:** JSON binary fields are standard base64. A decoded payload over 1048576 bytes is `INVALID_REQUEST`.
- **Time:**
  - inject `java.time.Clock`;
  - store `clock.instant().truncatedTo(ChronoUnit.MILLIS)`;
  - add years with `instant.atOffset(ZoneOffset.UTC).plusYears(n).toInstant()`;
  - API timestamps are ISO-8601 UTC.
- **Key choices:** environments DEV, SIT, UAT, PROD; validity of 1 or 2 years; the "Rotation due" window is 90 days.
- **Errors:** `application/problem+json`, with a top-level `code` holding the `ErrorCode` name.
- **Secrets:** no response or log line carries key material, plaintext or a full API key. The only exceptions are `plaintextKey` from `datakey` and the API key returned at registration.
- **Integration tests:**
  - one Postgres container and one Spring context are shared by all tests;
  - every test registers fresh applications with random names and never assumes empty tables;
  - `MutableClock` is reset after each test;
  - hard-coded aliases start with `1999`, so they never collide with generated ones.
- **Git:** all work happens on branch `feature/crypto-as-a-service`. Every commit message ends with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Review Focus

1. **The CaaS server is down while someone uses the console.** Expect a page saying "CaaS server is unreachable" with HTTP 503, not a Whitelabel 500. Test: Task 13 `serverDownShowsBanner`.
2. **Tokens or base64 pasted with stray spaces or newlines.** Expect tokens to be trimmed before parsing, and bad base64 to give a 400 that names the field. Tests: Task 4 `parseTrimsSurroundingWhitespace`, Task 9 `invalidBase64NamesTheField`.
3. **Empty input.** Expect empty plaintext to encrypt and decrypt back to empty, and hashing empty data to return the standard digest. Tests: Task 9 `emptyPlaintextRoundTrips`, Task 10 `hashesKnownVectors`.
4. **The master keystore opened with the wrong password.** Expect startup to fail with a message naming the keystore file. Test: Task 5 `wrongPasswordFailsNamingTheFile`.
5. **A console form submitted incomplete.** Expect the form to come back with a message, not a 500. Tests: Task 13 `missingNameReRendersForm`, Task 14 `missingProfileReRendersForm`.

---

## File Structure

```
pom.xml                                   parent: modules, properties, pluginManagement, enforcer
docker-compose.yml                        Postgres 19 on 5437
crypto-core/pom.xml, crypto-core/src/     today's library, moved
caas-server/
  pom.xml
  src/main/resources/application.yaml, application-dev.yaml, db/migration/V1__init.sql
  src/main/java/com/org/learning/caas/server/
    CaasServerApplication.java
    config/      CaasProperties, ClockConfig, WebConfig, OpenApiConfig
    domain/      KeyUsage, KeyProfile, Environment, KeyStatus, Direction, KeyRecord, Application,
                 KeyLifecycle, HashAlgorithm, JweHeader, CaasJwe, JwsHeader, CaasJws, JoseCrypto,
                 AliasGenerator
    error/       ErrorCode, CaasException, ProblemDetailsAdvice
    keystore/    MasterKey
    persistence/ ApplicationRepository, CryptoKeyRepository
    security/    ApiKeys, ApiKeyInterceptor
    service/     ApplicationService (+ RegisteredApplication, ApplicationSummary, KeyCounts), KeyService,
                 CryptoService
    api/         KeyView, Base64Fields
    api/admin/   AdminApplicationController, AdminKeyController, AdminDtos
    api/crypto/  CryptoController, DataKeyController, AppKeyController, CryptoDtos
  src/test/java/com/org/learning/caas/server/
    support/     TestcontainersConfig, MutableClock, TestClockConfig, IntegrationTest, ApiFixtures
    config/CaasPropertiesTest, SchemaTest, domain/*Test, keystore/MasterKeyTest, persistence/RepositoriesTest,
    security/ApiKeysTest, api/AdminApplicationApiTest, api/AdminKeyApiTest, api/EncryptDecryptApiTest,
    api/SignDataKeyHashApiTest, api/OpenApiTest
caas-console/
  pom.xml
  src/main/resources/application.yaml, application-dev.yaml, templates/*.html, static/css/caas.css,
    static/js/copy.js
  src/main/java/com/org/learning/caas/console/
    CaasConsoleApplication.java
    config/      ConsoleProperties, ClientConfig
    client/      CaasServerClient, RestCaasServerClient, CaasServerException, CaasServerUnavailableException
    client/model/ AppSummary, KeyCounts, RegisteredApp, KeyView
    web/         ApplicationsController, KeyInventoryController, KeyDetailController, ConsoleErrorAdvice,
                 DateFormats, RegisterAppForm, NewKeyForm
  src/test/java/com/org/learning/caas/console/
    support/     FakeCaasServerClient, ConsoleTestConfig, ConsolePageTest
    client/RestCaasServerClientTest, config/ConsolePropertiesTest, web/ApplicationsPagesTest, web/KeyPagesTest
README.md, images/icons/heading/README/14-crypto-as-a-service.svg
```

---

### Task 1: Move the library into `crypto-core`

**Files:**
- Modify: `pom.xml` (becomes the parent)
- Create: `crypto-core/pom.xml`
- Move: `src/` → `crypto-core/src/`
- Modify: `README.md` (§3 Quick start, §13 Project structure)

**Interfaces:**
- Produces: artifact `com.org.learning:crypto-core:1.0.0-SNAPSHOT`. Packages are unchanged (`com.org.learning.crypto.*`).

- [ ] **Step 1: Check the tree is clean.** Run `git status --porcelain`. Expected: nothing but `?? docs/`. Anything else means the owner's refactor isn't committed. Stop and ask the owner, and don't commit their work unless they say so.
- [ ] **Step 2: Create the branch and commit the docs**

```bash
git switch -c feature/crypto-as-a-service
git add docs/superpowers
git commit -m "docs: CaaS design and implementation plan" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

- [ ] **Step 3: Record the baseline.** Run `mvn -B verify | grep 'Tests run:' | tail -1`. Expected: `Tests run: N, Failures: 0, Errors: 0, Skipped: 0`. Note N.
- [ ] **Step 4: Move the sources:** `git mv src crypto-core/src`
- [ ] **Step 5: Write `crypto-core/pom.xml`.** It contains:
  - parent `com.org.learning:learning-crypto:1.0.0-SNAPSHOT`;
  - `artifactId` `crypto-core`;
  - today's `<description>`;
  - today's `junit-bom` import and today's three dependencies;
  - `exec-maven-plugin` with `<mainClass>com.org.learning.crypto.CryptoTour</mainClass>`.
- [ ] **Step 6: Rewrite the root `pom.xml` as the parent.** It contains:
  - `<packaging>pom</packaging>`, and `<modules>` listing only `crypto-core`;
  - today's properties, plus `spring-boot.version` 4.1.2, `springdoc.version` 3.2.0 and `testcontainers.version` 2.0.5;
  - a `<pluginManagement>` entry for the compiler, set as in Global Constraints;
  - `<pluginManagement>` entries for surefire (`trimStackTrace` false), exec and `spring-boot-maven-plugin` (`${spring-boot.version}`);
  - `<plugins>`: enforcer (today's rules), compiler and surefire;
  - no `<dependencyManagement>`.

  Reword the "standalone on purpose" comment: there is still no private parent, and Spring Boot reaches only the app modules, through its public BOM.
- [ ] **Step 7: Check the test count.** Run `mvn -B verify | grep 'Tests run:' | tail -1`. Expected: the same N, and `BUILD SUCCESS`.
- [ ] **Step 8: Check versions didn't move.** Run `mvn -B -pl crypto-core dependency:list -DincludeScope=test | grep -E 'bcprov|junit-jupiter-api|assertj-core'`. Expected: `1.87`, `6.1.3`, `3.27.7`.
- [ ] **Step 9: Check the tour still runs.** Run `mvn -q -pl crypto-core compile exec:java | grep -c '1. Non-keyed hashes'`. Expected: `1`.
- [ ] **Step 10: Update the README.**
  - §3: the tour becomes `mvn -q -pl crypto-core compile exec:java`; single-test commands get `-pl crypto-core`; the test count becomes N.
  - §13 tree: the root `pom.xml` (parent), `crypto-core/` holding its `pom.xml` and the old `src/` tree, and `docs/superpowers/`.
- [ ] **Step 11: Commit**

```bash
git add pom.xml crypto-core/pom.xml README.md
git commit -m "build: move the library into the crypto-core module" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 2: caas-server boots against Postgres with the schema

**Files:**
- Modify: `pom.xml` (add `<module>caas-server</module>`)
- Create: `caas-server/pom.xml`, `docker-compose.yml`
- Create: `caas-server/src/main/java/com/org/learning/caas/server/CaasServerApplication.java`, `config/CaasProperties.java`, `config/ClockConfig.java`
- Create: `caas-server/src/main/resources/application.yaml`, `application-dev.yaml`, `db/migration/V1__init.sql`
- Test: `caas-server/src/test/java/com/org/learning/caas/server/support/TestcontainersConfig.java`, `MutableClock.java`, `TestClockConfig.java`, `IntegrationTest.java`
- Test: `config/CaasPropertiesTest.java`, `SchemaTest.java`

**Interfaces:**
- Produces:
  - `@ConfigurationProperties("caas") @Validated record CaasProperties(@NotBlank String adminApiKey, @Valid @NotNull MasterKeyProperties masterKey)`
  - nested `record MasterKeyProperties(@NotBlank String keystorePath, @NotBlank String keystorePassword, @NotBlank String alias, boolean createIfMissing)`
  - a `Clock` bean (`Clock.systemUTC()`)
  - tables `application` and `crypto_key`
- Produces for tests:
  - `abstract class IntegrationTest`:
    - annotated `@SpringBootTest @AutoConfigureMockMvc @Import({TestcontainersConfig.class, TestClockConfig.class})`;
    - `public static final String ADMIN_KEY = "test-admin-key"`;
    - protected `MockMvc mvc`, `MutableClock clock`, `JdbcClient jdbc`;
    - `@AfterEach` resets the clock.
  - `final class MutableClock extends Clock`:
    - `public static final Instant START = Instant.parse("2026-12-09T12:00:00Z")`;
    - `advance(Duration)`, `set(Instant)`, `reset()`; the zone is UTC.

pom: the BOM imports from Global Constraints. Dependencies:
- `crypto-core` (`${project.version}`);
- `spring-boot-starter-webmvc`, `spring-boot-starter-validation`, `spring-boot-starter-jdbc`;
- `spring-boot-flyway`, `flyway-core`, `flyway-database-postgresql`;
- `postgresql` (runtime);
- `springdoc-openapi-starter-webmvc-ui` (`${springdoc.version}`);
- tests: `spring-boot-starter-test`, `spring-boot-starter-webmvc-test`, `spring-boot-testcontainers`, `testcontainers-junit-jupiter`, `testcontainers-postgresql`.

Build: `spring-boot-maven-plugin` with a `repackage` execution, and `<finalName>caas-server</finalName>`.

`V1__init.sql`:

```sql
create table application (
    id             uuid        primary key,
    name           text        not null,
    owner          text        not null,
    description    text,
    api_key_hash   char(64)    not null unique,
    api_key_prefix text        not null,
    created_at     timestamptz not null,
    updated_at     timestamptz not null
);
create unique index application_name_lower_idx on application (lower(name));

create table crypto_key (
    alias            varchar(32) primary key,
    application_id   uuid        not null references application (id),
    profile          text        not null,
    environment      text        not null,
    description      text,
    effective_at     timestamptz not null,
    expires_at       timestamptz not null,
    validity_years   int         not null,
    disabled         boolean     not null default false,
    rotated_from     varchar(32) references crypto_key (alias),
    rotated_to       varchar(32) references crypto_key (alias),
    rotated_at       timestamptz,
    wrapped_material bytea       not null,
    master_key_alias text        not null,
    created_at       timestamptz not null,
    updated_at       timestamptz not null,
    constraint crypto_key_environment_check check (environment in ('DEV', 'SIT', 'UAT', 'PROD')),
    constraint crypto_key_validity_check check (validity_years in (1, 2))
);
create index crypto_key_application_idx on crypto_key (application_id);
```

`application.yaml`:
- `server.port: 8080`
- datasource: `jdbc:postgresql://${POSTGRES_HOST:localhost}:${POSTGRES_PORT:5437}/${POSTGRES_DB:caas}`, with user and password `${POSTGRES_USER:caas}` and `${POSTGRES_PASSWORD:caas}`
- `spring.mvc.problemdetails.enabled: true`
- `caas.admin-api-key: ${CAAS_ADMIN_API_KEY:}`
- `caas.master-key.keystore-path: ${CAAS_MASTER_KEYSTORE:${user.home}/.caas/master-key.p12}`
- `caas.master-key.keystore-password: ${CAAS_MASTER_KEYSTORE_PASSWORD:}`
- `caas.master-key.alias: caas-master`
- `caas.master-key.create-if-missing: false`
- `springdoc.swagger-ui.path: /swagger-ui.html`

`application-dev.yaml`: `caas.admin-api-key: dev-admin-key`, `caas.master-key.keystore-password: dev-master-password`, `caas.master-key.create-if-missing: true`.

`docker-compose.yml`:
- service `postgres` from image `postgres:19`, `container_name: caas-postgres`, ports `"5437:5432"`;
- `POSTGRES_DB`, `POSTGRES_USER` and `POSTGRES_PASSWORD` all set to `caas`;
- volume `caas-postgres-data:/var/lib/postgresql`;
- healthcheck `pg_isready -U caas -d caas`.

Test support:
- `TestcontainersConfig` is a `@TestConfiguration(proxyBeanMethods = false)` with `@Bean @ServiceConnection PostgreSQLContainer postgres()` returning `new PostgreSQLContainer("postgres:18-alpine")` (`org.testcontainers.postgresql`).
- `TestClockConfig` declares `@Bean @Primary MutableClock`.
- `IntegrationTest` has a `@DynamicPropertySource` that sets:
  - `caas.admin-api-key=test-admin-key`;
  - `caas.master-key.keystore-path=<a static temp dir>/master.p12`;
  - `caas.master-key.keystore-password=test-password`;
  - `caas.master-key.create-if-missing=true`.

- [ ] **Step 1: Write the failing tests**

```java
class CaasPropertiesTest {
    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withUserConfiguration(Bind.class)
            .withPropertyValues("caas.master-key.keystore-path=/tmp/caas-test.p12",
                    "caas.master-key.keystore-password=pw", "caas.master-key.alias=caas-master");

    @EnableConfigurationProperties(CaasProperties.class)
    static class Bind {
    }

    @Test
    void startupFailsWithoutAdminKey() {
        runner.run(ctx -> assertThat(ctx).hasFailed());
    }

    @Test
    void bindsAdminKeyAndMasterKeySettings() {
        runner.withPropertyValues("caas.admin-api-key=k", "caas.master-key.create-if-missing=true")
                .run(ctx -> {
                    CaasProperties p = ctx.getBean(CaasProperties.class);
                    assertThat(p.adminApiKey()).isEqualTo("k");
                    assertThat(p.masterKey().createIfMissing()).isTrue();
                });
    }
}

class SchemaTest extends IntegrationTest {
    @Test
    void flywayCreatesBothTables() {
        assertThat(jdbc.sql("select count(*) from information_schema.tables "
                + "where table_name in ('application', 'crypto_key')").query(Long.class).single()).isEqualTo(2L);
    }

    @Test
    void environmentIsConstrainedToTheFourNames() {
        assertThat(jdbc.sql("select pg_get_constraintdef(oid) from pg_constraint "
                + "where conname = 'crypto_key_environment_check'").query(String.class).single())
                .contains("DEV", "SIT", "UAT", "PROD");
    }
}
```

- [ ] **Step 2: Run them to see them fail.** Run `mvn -B -pl caas-server -am verify`. Expected: compilation failure (`CaasProperties` and `IntegrationTest` are missing).
- [ ] **Step 3: Implement everything in the Files list,** as specified above. `CaasServerApplication` is annotated `@SpringBootApplication @ConfigurationPropertiesScan` and declares no beans.
- [ ] **Step 4: Run the tests to see them pass.** Run `mvn -B -pl caas-server -am verify`. Expected: `BUILD SUCCESS`.
- [ ] **Step 5: Check the dev run.** Run `docker compose up -d && mvn -q -pl caas-server -am package -DskipTests && java -jar caas-server/target/caas-server.jar --spring.profiles.active=dev`. Expected: the log shows `Started CaasServerApplication`. Then stop it.
- [ ] **Step 6: Commit:** `git add pom.xml docker-compose.yml caas-server && git commit -m "feat(caas-server): boot against Postgres with the Flyway schema" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"`

---

### Task 3: Domain types and the key lifecycle rules

**Files:**
- Create in `caas-server/src/main/java/com/org/learning/caas/server/`: `error/ErrorCode.java`, `error/CaasException.java`, `domain/KeyUsage.java`, `domain/KeyProfile.java`, `domain/Environment.java`, `domain/KeyStatus.java`, `domain/Direction.java`, `domain/KeyRecord.java`, `domain/Application.java`, `domain/KeyLifecycle.java`
- Test: `domain/KeyProfileTest.java`, `domain/KeyLifecycleTest.java`

**Interfaces:**
- Produces:
  - `enum ErrorCode { UNAUTHORIZED(401), APPLICATION_NOT_FOUND(404), KEY_NOT_FOUND(404), WRONG_KEY_USAGE(400), KEY_ROTATED(409), KEY_EXPIRED(409), KEY_DISABLED(409), DECRYPTION_FAILED(422), INVALID_REQUEST(400), CONFLICT(409); int httpStatus() }`. `APPLICATION_NOT_FOUND` is an addition: the spec's table has no code for an unknown application id.
  - `class CaasException extends RuntimeException`:
    - constructors `CaasException(ErrorCode code, String detail)` and `CaasException(ErrorCode code, String detail, Map<String, Object> properties)`;
    - accessors `ErrorCode code()` and `Map<String, Object> properties()`;
    - the detail is the message;
    - it has a `serialVersionUID`.
  - `enum KeyUsage { ENCRYPT_DECRYPT, SIGN_VERIFY, WRAP_UNWRAP; String label(); List<String> operations(); String tokenType() }`. Labels are `"Encrypt, Decrypt"`, `"Sign, Verify"` and `"Wrap key, Unwrap key"`. Operations are `ENCRYPT, DECRYPT`, `SIGN, VERIFY` and `WRAP_KEY, UNWRAP_KEY`. Token types (the JOSE `typ`) are `caas-ciphertext`, `caas-sig` and `caas-dek`.
  - `enum KeyProfile { JWE_A128KW, JWE_A256KW, HMAC_SHA256, HMAC_SHA384, HMAC_SHA512, AES256_KW; String code(); String format(); KeyUsage usage(); int materialLength(); String joseAlg(); static KeyProfile fromCode(String code); MacFunction mac(byte[] material) }`:
    - codes, formats and usages are exactly as in spec §5.2. Since 2026-12-10 there is no ChaCha20-Poly1305 profile, and the encryption profiles are `JWE-A128KW` and `JWE-A256KW` (formerly `AES128-GCM` and `AES256-GCM`);
    - material lengths are 16, 32, 32, 48, 64 and 32;
    - `joseAlg()` is `A128KW`, `A256KW`, `HS256`, `HS384`, `HS512` and `A256KW`;
    - `mac` builds `new Hmac(Hmac.Algorithm.HMAC_SHA256 | HMAC_SHA384 | HMAC_SHA512, material)`, and throws `IllegalStateException` for a profile that isn't Sign/Verify;
    - an unknown or null code throws `CaasException(INVALID_REQUEST)`.
  - `enum Environment { DEV, SIT, UAT, PROD; static Environment fromName(String name) }`. An unknown name throws `CaasException(INVALID_REQUEST)`.
  - `enum KeyStatus { ACTIVE, GRACE, EXPIRED, DISABLED }` and `enum Direction { PROTECT, UNPROTECT }`. PROTECT covers encrypt, sign and wrap. UNPROTECT covers decrypt, verify and unwrap.
  - `record KeyRecord(String alias, UUID applicationId, KeyProfile profile, Environment environment, String description, Instant effectiveAt, Instant expiresAt, int validityYears, boolean disabled, String rotatedFrom, String rotatedTo, Instant rotatedAt, byte[] wrappedMaterial, String masterKeyAlias, Instant createdAt, Instant updatedAt)`
  - `record Application(UUID id, String name, String owner, String description, String apiKeyHash, String apiKeyPrefix, Instant createdAt, Instant updatedAt)`
  - `final class KeyLifecycle`:
    - `static final Duration ROTATION_DUE_WINDOW = Duration.ofDays(90)`;
    - `static KeyStatus statusOf(KeyRecord key, Instant now)`: checked in the order Expired (`!now.isBefore(expiresAt)`), then Disabled, then Grace (`rotatedTo != null`), then Active;
    - `static boolean rotationDue(KeyRecord key, Instant now)`: Active and `!expiresAt.isAfter(now.plus(ROTATION_DUE_WINDOW))`;
    - `static boolean allows(KeyStatus status, Direction direction)`;
    - `static Instant expiryFor(Instant effectiveAt, int validityYears)`.

- [ ] **Step 1: Write the failing tests**

```java
class KeyLifecycleTest {
    static final Instant T0 = Instant.parse("2026-12-09T12:00:00Z");

    static KeyRecord key(Instant expiresAt, boolean disabled, String rotatedTo) {
        return new KeyRecord("19990000000000001", UUID.randomUUID(), KeyProfile.JWE_A256KW, Environment.DEV, null,
                T0.minus(Duration.ofDays(1)), expiresAt, 1, disabled, null, rotatedTo, null, new byte[40],
                "caas-master", T0, T0);
    }

    @Test void activeBeforeExpiry() { assertThat(statusOf(key(T0.plusSeconds(1), false, null), T0)).isEqualTo(ACTIVE); }
    @Test void expiredExactlyAtExpiresAt() { assertThat(statusOf(key(T0, false, null), T0)).isEqualTo(EXPIRED); }
    @Test void expiredWinsOverDisabledAndGrace() { assertThat(statusOf(key(T0, true, "19990000000000002"), T0)).isEqualTo(EXPIRED); }
    @Test void disabledWinsOverGrace() { assertThat(statusOf(key(T0.plusSeconds(60), true, "19990000000000002"), T0)).isEqualTo(DISABLED); }
    @Test void rotatedKeyIsInGrace() { assertThat(statusOf(key(T0.plusSeconds(60), false, "19990000000000002"), T0)).isEqualTo(GRACE); }

    @Test
    void rotationDueFromNinetyDaysOut() {
        assertThat(rotationDue(key(T0.plus(Duration.ofDays(90)), false, null), T0)).isTrue();
        assertThat(rotationDue(key(T0.plus(Duration.ofDays(91)), false, null), T0)).isFalse();
        assertThat(rotationDue(key(T0.plus(Duration.ofDays(10)), false, "19990000000000002"), T0)).isFalse();
    }

    @Test
    void allowsMatchesTheSpecMatrix() {
        assertThat(allows(ACTIVE, PROTECT)).isTrue();
        assertThat(allows(ACTIVE, UNPROTECT)).isTrue();
        assertThat(allows(GRACE, PROTECT)).isFalse();
        assertThat(allows(GRACE, UNPROTECT)).isTrue();
        for (KeyStatus s : List.of(EXPIRED, DISABLED)) {
            for (Direction d : Direction.values()) {
                assertThat(allows(s, d)).isFalse();
            }
        }
    }

    @Test
    void expiryAddsCalendarYearsInUtc() {
        assertThat(expiryFor(Instant.parse("2026-12-09T17:10:50.847Z"), 2)).isEqualTo(Instant.parse("2028-12-09T17:10:50.847Z"));
        assertThat(expiryFor(Instant.parse("2028-02-29T00:00:00Z"), 1)).isEqualTo(Instant.parse("2029-02-28T00:00:00Z"));
    }
}

class KeyProfileTest {
    @Test
    void codesFormatsUsagesAndJoseAlgorithms() {
        assertThat(KeyProfile.fromCode("JWE-A256KW")).isEqualTo(JWE_A256KW);
        assertThat(JWE_A256KW.format()).isEqualTo("AES 256");
        assertThat(HMAC_SHA384.format()).isEqualTo("HMAC 384");
        assertThat(AES256_KW.usage()).isEqualTo(KeyUsage.WRAP_UNWRAP);
        assertThat(KeyUsage.WRAP_UNWRAP.label()).isEqualTo("Wrap key, Unwrap key");
        assertThat(KeyUsage.ENCRYPT_DECRYPT.operations()).containsExactly("ENCRYPT", "DECRYPT");
        assertThat(Arrays.stream(KeyProfile.values()).map(KeyProfile::joseAlg))
                .containsExactly("A128KW", "A256KW", "HS256", "HS384", "HS512", "A256KW");
        assertThat(Arrays.stream(KeyUsage.values()).map(KeyUsage::tokenType))
                .containsExactly("caas-ciphertext", "caas-sig", "caas-dek");
    }

    @Test
    void materialLengths() {
        assertThat(Arrays.stream(KeyProfile.values()).map(KeyProfile::materialLength))
                .containsExactly(16, 32, 32, 48, 64, 32);
    }

    @Test
    void unknownNamesAreInvalidRequests() {
        for (String code : Arrays.asList("AES-ECB", "CHACHA20-POLY1305", "AES256-GCM", null)) {
            assertThatThrownBy(() -> KeyProfile.fromCode(code)).isInstanceOfSatisfying(CaasException.class,
                    e -> assertThat(e.code()).isEqualTo(ErrorCode.INVALID_REQUEST));
        }
        for (String name : Arrays.asList("QA", null)) {
            assertThatThrownBy(() -> Environment.fromName(name)).isInstanceOfSatisfying(CaasException.class,
                    e -> assertThat(e.code()).isEqualTo(ErrorCode.INVALID_REQUEST));
        }
    }

    @Test
    void macProfilesUseTheMatchingHmac() {
        assertThat(HMAC_SHA512.mac(Bytes.random(64)).algorithm()).isEqualTo("HmacSHA512");
        assertThatThrownBy(() -> JWE_A256KW.mac(new byte[32])).isInstanceOf(IllegalStateException.class);
    }
}
```

- [ ] **Step 2: Run them to see them fail.** Run `mvn -B -pl caas-server -am test -Dtest='KeyLifecycleTest,KeyProfileTest' -Dsurefire.failIfNoSpecifiedTests=false`. Expected: compilation failure.
- [ ] **Step 3: Implement the types listed in Interfaces.**
- [ ] **Step 4: Run them to see them pass,** with the same command. Expected: `BUILD SUCCESS`.
- [ ] **Step 5: Commit:** `git add caas-server && git commit -m "feat(caas-server): key profiles, environments and lifecycle rules" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"`

---

### Task 4: JOSE tokens (JWE and JWS), hash algorithms and alias generation

**Files:**
- Create: `caas-server/src/main/java/com/org/learning/caas/server/domain/JweHeader.java`, `CaasJwe.java`, `JwsHeader.java`, `CaasJws.java`, `JoseCrypto.java`, `HashAlgorithm.java`, `AliasGenerator.java`
- Modify: `caas-server/pom.xml`, adding the test dependency `com.nimbusds:nimbus-jose-jwt` (version from the Spring Boot BOM)
- Test: `domain/CaasJweTest.java`, `domain/CaasJwsTest.java`, `domain/JoseCryptoTest.java`, `domain/HashAlgorithmTest.java`, `domain/AliasGeneratorTest.java`

**Interfaces:**
- Consumes: `CaasException` and `ErrorCode.INVALID_REQUEST` (Task 3), and crypto-core's `AesKeyWrap`, `AesGcm`, `AesKeys`, `Bytes` and `MacFunction`.
- Produces (spec §5.4):
  - `record JweHeader(String alg, String enc, String kid, String typ)`:
    - the compact constructor requires `alg` in {`A128KW`, `A256KW`}, `enc` = `A256GCM`, a 17-digit `kid` and `typ` in {`caas-ciphertext`, `caas-dek`}, and throws `IllegalArgumentException` otherwise;
    - `String encode()` is base64url, without padding, of exactly `{"alg":"…","enc":"…","kid":"…","typ":"…"}`;
    - `static JweHeader decode(String segment)` accepts only that canonical form: re-encoding must give back the segment, at most 256 characters. Anything else is `INVALID_REQUEST`.
  - `record JwsHeader(String alg, String kid, String typ)` works the same way for `{"alg":"…","kid":"…","typ":"…"}`, with `alg` in {`HS256`, `HS384`, `HS512`} and `typ` = `caas-sig`.
  - `record CaasJwe(String protectedHeader, String encryptedKey, String iv, String ciphertext, String tag)`:
    - `static CaasJwe parse(String text)`:
      - null is `INVALID_REQUEST`;
      - it trims, and allows at most 1,400,000 characters;
      - it requires exactly five segments, each in canonical unpadded base64url;
      - the header must decode with `JweHeader.decode`;
      - the encrypted key must be 40 bytes, the IV 12 and the tag 16. The ciphertext may be empty;
      - anything else is `INVALID_REQUEST`;
    - `String compact()`, `JweHeader header()`, `byte[] encryptedKeyBytes()`, `ivBytes()`, `ciphertextBytes()` and `tagBytes()`.
  - `record CaasJws(String protectedHeader, String signature)`:
    - `static CaasJws parse(String text)` requires three segments with an empty middle (a detached payload), and a header that decodes with `JwsHeader.decode`;
    - `String compact()` returns `protectedHeader + ".." + signature`;
    - `JwsHeader header()` and `byte[] signatureBytes()`.
  - `final class JoseCrypto`:
    - `static CaasJwe encrypt(JweHeader header, byte[] kek, byte[] plaintext, byte[] callerAad)`:
      - a fresh CEK from `Bytes.random(32)`, wrapped with `AesKeyWrap.wrap(kek, cek)`;
      - `new AesGcm(AesKeys.of(cek)).encrypt(plaintext, associatedData(header.encode(), callerAad))`, split into IV, ciphertext and tag;
      - the CEK is zeroed afterwards;
    - `static byte[] decrypt(CaasJwe token, byte[] kek, byte[] callerAad)`: unwraps, joins IV ‖ ciphertext ‖ tag and decrypts. Any failure throws crypto-core's `CryptoException`. The CEK is zeroed afterwards;
    - `static CaasJws sign(JwsHeader header, MacFunction mac, byte[] message)` and `static boolean verify(CaasJws token, MacFunction mac, byte[] message)`. The MAC covers ASCII(`header` + "." + BASE64URL(message)), and `verify` uses `MacFunction.verify`;
    - `static byte[] associatedData(String encodedHeader, byte[] callerAad)`: ASCII(`encodedHeader`) when `callerAad` is empty, otherwise ASCII(`encodedHeader` + "." + BASE64URL(`callerAad`)).
  - `enum HashAlgorithm { SHA_256, SHA_384, SHA_512, SHA3_256, SHA3_512, BLAKE2B_512, BLAKE3_256; String displayName(); HashFunction function(); static HashAlgorithm fromName(String name) }`:
    - display names are `SHA-256`, `SHA-384`, `SHA-512`, `SHA3-256`, `SHA3-512`, `BLAKE2b-512` and `BLAKE3-256`;
    - the functions are `Sha2.SHA_256`, `Sha2.SHA_384`, `Sha2.SHA_512`, `Sha3.SHA3_256`, `Sha3.SHA3_512`, `new Blake2b(64)` and `new Blake3(32)`;
    - `fromName` ignores case, and throws `INVALID_REQUEST` for anything else.
  - `@Component final class AliasGenerator`:
    - constructor `AliasGenerator(Clock clock)`;
    - `synchronized String next()` takes `max(clock.millis(), last + 1)` and formats it as `yyyyMMddHHmmssSSS` in UTC.

- [ ] **Step 1: Write the failing tests.** The JOSE tests live in the repo. Their names and literal expectations:
  - `CaasJweTest`:
    - `headerIsCanonicalJsonInUnpaddedBase64Url`: `new JweHeader("A256KW", "A256GCM", "20261209171050847", "caas-ciphertext").encode()` equals `eyJhbGciOiJBMjU2S1ciLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiMjAyNjEyMDkxNzEwNTA4NDciLCJ0eXAiOiJjYWFzLWNpcGhlcnRleHQifQ` (computed with Python);
    - `parseSplitsFiveSegmentsAndTrims`;
    - `rejectsMalformedTokens`. Bad tokens: null, empty, four or six segments, padding, a space, a non-canonical last character, a 32-byte encrypted key, an 11-byte IV, a 15-byte tag. Bad headers: an unknown member, `zip`, members reordered, a duplicate member, `alg` `dir`, `enc` `A128GCM`, another `typ`, a kid that isn't 17 digits.
  - `CaasJwsTest`: the canonical header literal `eyJhbGciOiJIUzI1NiIsImtpZCI6IjIwMjYxMjA5MTcxMDUwODQ3IiwidHlwIjoiY2Fhcy1zaWcifQ`; `compact()` is `header..signature`; `parse` refuses a non-empty middle, two or four segments, `alg` `none` and a `typ` other than `caas-sig`.
  - `JoseCryptoTest`:
    - `roundTripsUnderA256kwAndA128kw`, with and without caller AAD and with empty plaintext;
    - `everyTokenGetsItsOwnCek`: two encryptions of the same plaintext differ in encrypted key, IV and ciphertext;
    - `associatedDataFollowsRfc7516`: no caller AAD gives ASCII(header); caller AAD `ctx` gives ASCII(header + ".Y3R4");
    - `anyChangedSegmentWrongAadOrWrongKekFails`, each with a `CryptoException`;
    - `nimbusDecryptsOurJwe`: Nimbus `JWEObject.parse(token.compact())` decrypted with `new AESDecrypter(kek)` gives back the plaintext, under A256KW and A128KW;
    - `nimbusVerifiesOurDetachedJws`: `JWSObject.parse(token.compact(), new Payload(message)).verify(new MACVerifier(key))` is true for HS256, HS384 and HS512;
    - `jwsVerifyFailsForAnotherMessageOrKey`.

  The hash and alias tests:

```java
class HashAlgorithmTest {
    @Test
    void offersExactlyTheSpecList() {
        assertThat(Arrays.stream(HashAlgorithm.values()).map(HashAlgorithm::displayName)).containsExactly(
                "SHA-256", "SHA-384", "SHA-512", "SHA3-256", "SHA3-512", "BLAKE2b-512", "BLAKE3-256");
    }

    @Test
    void sha256OfAbc() {
        assertThat(Bytes.hex(HashAlgorithm.fromName("sha-256").function().hash(Bytes.utf8("abc"))))
                .isEqualTo("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    @Test
    void legacyNamesAreRejected() {
        for (String n : List.of("MD5", "SHA-1", "")) {
            assertThatThrownBy(() -> HashAlgorithm.fromName(n)).isInstanceOf(CaasException.class);
        }
    }
}

class AliasGeneratorTest {
    @Test
    void formatsUtcTimestampAndStaysUniqueWithinOneMillisecond() {
        var gen = new AliasGenerator(Clock.fixed(Instant.parse("2026-12-09T17:10:50.847Z"), ZoneOffset.UTC));
        assertThat(gen.next()).isEqualTo("20261209171050847");
        assertThat(gen.next()).isEqualTo("20261209171050848");
    }

    @Test
    void thousandAliasesAreDistinctSeventeenDigitStrings() {
        var gen = new AliasGenerator(Clock.systemUTC());
        Set<String> aliases = IntStream.range(0, 1000).mapToObj(i -> gen.next()).collect(Collectors.toSet());
        assertThat(aliases).hasSize(1000).allMatch(a -> a.matches("\\d{17}"));
    }
}
```

- [ ] **Step 2: Run them to see them fail.** Run `mvn -B -pl caas-server -am test -Dtest='CaasJweTest,CaasJwsTest,JoseCryptoTest,HashAlgorithmTest,AliasGeneratorTest' -Dsurefire.failIfNoSpecifiedTests=false`. Expected: compilation failure.
- [ ] **Step 3: Implement the types listed in Interfaces, and add the Nimbus test dependency.**
- [ ] **Step 4: Run them to see them pass,** with the same command. Expected: `BUILD SUCCESS`.
- [ ] **Step 5: Commit:** `git add caas-server && git commit -m "feat(caas-server): JWE and JWS tokens, hash algorithms and alias generation" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"`

---

### Task 5: Master key

**Files:**
- Create: `caas-server/src/main/java/com/org/learning/caas/server/keystore/MasterKey.java`
- Test: `keystore/MasterKeyTest.java`

**Interfaces:**
- Consumes: `CaasProperties` (Task 2), and crypto-core's `SecretKeyStore`, `AesKeys` and `AesKeyWrap`.
- Produces: `@Component final class MasterKey`:
  - constructor `MasterKey(CaasProperties properties)`. If the file exists, it calls `SecretKeyStore.load`. If not and `createIfMissing` is set, it creates the parent directories, then generates the key with `AesKeys.generate(256)` and saves it with `SecretKeyStore.save`. Otherwise it throws `IllegalStateException`, naming the path and `caas.master-key.create-if-missing`.
  - `String alias()`;
  - `byte[] wrap(byte[] material)`, which uses `AesKeyWrap.wrap`;
  - `byte[] unwrap(byte[] wrapped)`.

- [ ] **Step 1: Write the failing test**

```java
class MasterKeyTest {
    @TempDir Path dir;

    static CaasProperties props(Path file, String password, boolean create) {
        return new CaasProperties("admin",
                new CaasProperties.MasterKeyProperties(file.toString(), password, "caas-master", create));
    }

    @Test
    void createsTheKeystoreWhenMissingAndAllowed() {
        Path f = dir.resolve("nested/master.p12");
        assertThat(new MasterKey(props(f, "pw", true)).alias()).isEqualTo("caas-master");
        assertThat(f).exists();
    }

    @Test
    void reloadsTheSameKeyOnNextStart() {
        Path f = dir.resolve("master.p12");
        byte[] material = Bytes.random(32);
        byte[] wrapped = new MasterKey(props(f, "pw", true)).wrap(material);
        assertThat(new MasterKey(props(f, "pw", false)).unwrap(wrapped)).isEqualTo(material);
    }

    @Test
    void failsWhenMissingAndNotAllowed() {
        assertThatThrownBy(() -> new MasterKey(props(dir.resolve("none.p12"), "pw", false)))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("none.p12").hasMessageContaining("create-if-missing");
    }

    @Test
    void wrongPasswordFailsNamingTheFile() {
        Path f = dir.resolve("master.p12");
        new MasterKey(props(f, "pw", true));
        assertThatThrownBy(() -> new MasterKey(props(f, "wrong", false))).hasMessageContaining("master.p12");
    }

    @Test
    void wrapsEveryMaterialLengthTheProfilesUse() {
        MasterKey mk = new MasterKey(props(dir.resolve("m.p12"), "pw", true));
        for (int n : new int[] {16, 32, 48, 64}) {
            byte[] m = Bytes.random(n);
            byte[] w = mk.wrap(m);
            assertThat(w).hasSize(n + 8).isNotEqualTo(m);
            assertThat(mk.unwrap(w)).isEqualTo(m);
        }
    }
}
```

- [ ] **Step 2: Run it to see it fail.** Run `mvn -B -pl caas-server -am test -Dtest=MasterKeyTest -Dsurefire.failIfNoSpecifiedTests=false`. Expected: compilation failure.
- [ ] **Step 3: Implement `MasterKey`** as specified in Interfaces.
- [ ] **Step 4: Run all the module's tests** (the shared context now creates a `MasterKey` from the temp path): `mvn -B -pl caas-server -am verify`. Expected: `BUILD SUCCESS`.
- [ ] **Step 5: Commit:** `git add caas-server && git commit -m "feat(caas-server): master key in a PKCS12 file wraps all key material" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"`

---

### Task 6: Repositories

**Files:**
- Create: `caas-server/src/main/java/com/org/learning/caas/server/persistence/ApplicationRepository.java`, `CryptoKeyRepository.java`
- Test: `persistence/RepositoriesTest.java`

**Interfaces:**
- Consumes: `Application`, `KeyRecord`, `KeyProfile.fromCode` and `Environment.fromName` (Task 3).
- Produces (both are `@Repository` classes taking a `JdbcClient`):
  - `ApplicationRepository`:
    - `void insert(Application app)`;
    - `Optional<Application> findById(UUID id)`;
    - `Optional<Application> findByApiKeyHash(String apiKeyHash)`;
    - `List<Application> findAll()`, newest `created_at` first.
  - `CryptoKeyRepository`:
    - `void insert(KeyRecord key)`;
    - `Optional<KeyRecord> findByAlias(String alias)`;
    - `List<KeyRecord> findByApplication(UUID applicationId)`, ordered by `updated_at desc, alias desc`;
    - `boolean markRotated(String alias, String rotatedTo, Instant at)`: one `update ... set rotated_to, rotated_at, updated_at where alias = ? and rotated_to is null`; true if a row changed;
    - `void setDisabled(String alias, boolean disabled, Instant at)`, which also sets `updated_at`.
  - Timestamps: write them as `OffsetDateTime.ofInstant(i, ZoneOffset.UTC)` and read them with `rs.getObject(col, OffsetDateTime.class).toInstant()`. pgjdbc doesn't map `Instant` directly.

- [ ] **Step 1: Write the failing test**

```java
class RepositoriesTest extends IntegrationTest {
    @Autowired ApplicationRepository applications;
    @Autowired CryptoKeyRepository keys;

    static String alias() {
        return "1999" + "%013d".formatted(ThreadLocalRandom.current().nextLong(10_000_000_000_000L));
    }

    static Application app(String name) {
        return new Application(UUID.randomUUID(), name, "team", null, Sha2.SHA_256.hex(Bytes.utf8(name)),
                "caas_abcdefg", MutableClock.START, MutableClock.START);
    }

    static KeyRecord key(String alias, UUID appId, Instant updatedAt) {
        Instant t = MutableClock.START;
        return new KeyRecord(alias, appId, KeyProfile.JWE_A256KW, Environment.DEV, "d", t,
                t.plus(Duration.ofDays(365)), 1, false, null, null, null, Bytes.random(40), "caas-master", t, updatedAt);
    }

    @Test
    void findsApplicationsByIdAndApiKeyHash() {
        Application a = app("a-" + UUID.randomUUID());
        applications.insert(a);
        assertThat(applications.findById(a.id())).contains(a);
        assertThat(applications.findByApiKeyHash(a.apiKeyHash())).contains(a);
    }

    @Test
    void namesAreUniqueIgnoringCase() {
        String n = "Payments-" + UUID.randomUUID();
        applications.insert(app(n));
        assertThatThrownBy(() -> applications.insert(app(n.toLowerCase()))).isInstanceOf(DuplicateKeyException.class);
    }

    @Test
    void keyRoundTripsEveryColumn() {
        Application a = app("k-" + UUID.randomUUID());
        applications.insert(a);
        KeyRecord k = key(alias(), a.id(), MutableClock.START);
        keys.insert(k);
        assertThat(keys.findByAlias(k.alias())).get().usingRecursiveComparison().isEqualTo(k);
    }

    @Test
    void markRotatedSucceedsOnlyOnce() {
        Application a = app("r-" + UUID.randomUUID());
        applications.insert(a);
        KeyRecord k1 = key(alias(), a.id(), MutableClock.START), k2 = key(alias(), a.id(), MutableClock.START),
                k3 = key(alias(), a.id(), MutableClock.START);
        List.of(k1, k2, k3).forEach(keys::insert);
        assertThat(keys.markRotated(k1.alias(), k2.alias(), MutableClock.START)).isTrue();
        assertThat(keys.markRotated(k1.alias(), k3.alias(), MutableClock.START)).isFalse();
        assertThat(keys.findByAlias(k1.alias()).orElseThrow().rotatedTo()).isEqualTo(k2.alias());
    }

    @Test
    void listsNewestUpdateFirstThenAliasDescending() {
        Application a = app("l-" + UUID.randomUUID());
        applications.insert(a);
        Instant later = MutableClock.START.plus(Duration.ofDays(1));
        long base = Long.parseLong(alias());
        KeyRecord old = key(String.valueOf(base), a.id(), MutableClock.START);
        KeyRecord b = key(String.valueOf(base + 1), a.id(), later), c = key(String.valueOf(base + 2), a.id(), later);
        List.of(old, b, c).forEach(keys::insert);
        assertThat(keys.findByApplication(a.id())).extracting(KeyRecord::alias)
                .containsExactly(c.alias(), b.alias(), old.alias());
    }
}
```

- [ ] **Step 2: Run it to see it fail.** Run `mvn -B -pl caas-server -am test -Dtest=RepositoriesTest -Dsurefire.failIfNoSpecifiedTests=false`. Expected: compilation failure.
- [ ] **Step 3: Implement both repositories** as specified in Interfaces.
- [ ] **Step 4: Run it to see it pass,** with the same command. Expected: `BUILD SUCCESS`.
- [ ] **Step 5: Commit:** `git add caas-server && git commit -m "feat(caas-server): JDBC repositories for applications and keys" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"`

---

### Task 7: Admin API for applications, API-key auth and problem details

**Files:**
- Create in `caas-server/src/main/java/com/org/learning/caas/server/`:
  - `security/ApiKeys.java`, `security/ApiKeyInterceptor.java`, `config/WebConfig.java`
  - `error/ProblemDetailsAdvice.java`
  - `service/ApplicationService.java`, `service/RegisteredApplication.java`, `service/ApplicationSummary.java`, `service/KeyCounts.java`
  - `api/admin/AdminDtos.java`, `api/admin/AdminApplicationController.java`
- Create (test): `support/ApiFixtures.java`
- Modify (test): `support/IntegrationTest.java`, adding `protected ApiFixtures fixtures`, created in `@BeforeEach`
- Test: `security/ApiKeysTest.java`, `api/AdminApplicationApiTest.java`

**Interfaces:**
- Consumes: the repositories (Task 6), `KeyLifecycle` (Task 3) and `Clock`.
- Produces:
  - `final class ApiKeys`:
    - `static String generate()` returns `"caas_"` plus the base64url form, without padding, of 32 bytes from `Bytes.random`;
    - `static String hash(String apiKey)` returns `Sha2.SHA_256.hex(Bytes.utf8(apiKey))`;
    - `static String prefix(String apiKey)` returns the first 12 characters.
  - `class ApiKeyInterceptor implements HandlerInterceptor`, registered by `WebConfig` for `/api/v1/**`:
    - constants `HEADER = "X-API-Key"` and `CALLER = "caas.caller"`;
    - on `/api/v1/admin/**` it requires the admin key, compared in constant time with `MessageDigest.isEqual`;
    - on the other paths it requires `applicationService.authenticate(key)` and stores the caller's `Application` in request attribute `CALLER`;
    - any failure throws `CaasException(UNAUTHORIZED, "missing or invalid API key")`.
  - `@RestControllerAdvice ProblemDetailsAdvice`:
    - maps `CaasException` to a `ProblemDetail` with the code's status, `title` = code name, the detail, top-level `code`, plus every entry of `properties()`;
    - maps `MethodArgumentNotValidException`, `HandlerMethodValidationException`, `HttpMessageNotReadableException`, `MethodArgumentTypeMismatchException` and `MissingServletRequestParameterException` to `INVALID_REQUEST`;
    - always uses content type `application/problem+json`.
  - `ApplicationService`:
    - `RegisteredApplication register(String name, String owner, String description)`. It trims the name and requires a non-blank name of at most 100 characters and a non-blank owner, otherwise `INVALID_REQUEST`. A `DuplicateKeyException` becomes `CONFLICT`.
    - `List<ApplicationSummary> list()`;
    - `ApplicationSummary get(UUID id)`, which throws `APPLICATION_NOT_FOUND`;
    - `Application require(UUID id)`;
    - `Optional<Application> authenticate(String apiKey)`.
  - Records:
    - `record RegisteredApplication(Application application, String apiKey)`;
    - `record ApplicationSummary(Application application, KeyCounts keyCounts)`;
    - `record KeyCounts(int active, int grace, int expired, int disabled, int rotationDue)`, with `static KeyCounts of(List<KeyRecord> keys, Instant now)`.
  - `AdminDtos`, with nested public records:
    - `RegisterApplicationRequest(String name, String owner, String description)`;
    - `ApplicationResponse(UUID id, String name, String owner, String description, String apiKeyPrefix, KeyCounts keyCounts, Instant createdAt)`;
    - `RegisteredApplicationResponse(UUID id, String name, String owner, String description, String apiKey, String apiKeyPrefix, Instant createdAt)`.
  - Endpoints:
    - `POST /api/v1/admin/apps` → 201 `RegisteredApplicationResponse`;
    - `GET /api/v1/admin/apps` → `List<ApplicationResponse>`;
    - `GET /api/v1/admin/apps/{appId}` → `ApplicationResponse`.
  - `ApiFixtures` (tests):
    - constructor `ApiFixtures(MockMvc mvc)` and `record App(UUID id, String apiKey)`;
    - `static String json(String singleQuoted)`, which replaces `'` with `"`;
    - `ResultActions post(String path, String apiKey, String json)` (JSON body; a null `apiKey` means no header);
    - `ResultActions get(String path, String apiKey)`;
    - `App registerApp()`, with name `app-<uuid>` and owner `team`.

- [ ] **Step 1: Write the failing tests**

```java
class ApiKeysTest {
    @Test void generatesDistinctPrefixedKeys() { assertThat(ApiKeys.generate()).matches("caas_[A-Za-z0-9_-]{43}").isNotEqualTo(ApiKeys.generate()); }
    @Test void hashIsSha256Hex() { assertThat(ApiKeys.hash("abc")).isEqualTo("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"); }
    @Test void prefixIsTwelveCharacters() { assertThat(ApiKeys.prefix("caas_Ab3dE9xYZ0123")).isEqualTo("caas_Ab3dE9x"); }
}

class AdminApplicationApiTest extends IntegrationTest {
    @Test
    void registerReturnsTheApiKeyOnce() throws Exception {
        String name = "payments-" + UUID.randomUUID();
        String body = fixtures.post("/api/v1/admin/apps", ADMIN_KEY,
                        json("{'name':'%s','owner':'team-payments','description':'card payments'}".formatted(name)))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.name").value(name))
                .andExpect(jsonPath("$.apiKey").value(matchesPattern("caas_[A-Za-z0-9_-]{43}")))
                .andExpect(jsonPath("$.apiKeyPrefix").value(matchesPattern("caas_[A-Za-z0-9_-]{7}")))
                .andReturn().getResponse().getContentAsString();
        String id = JsonPath.read(body, "$.id");
        fixtures.get("/api/v1/admin/apps/" + id, ADMIN_KEY)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.apiKey").doesNotExist())
                .andExpect(jsonPath("$.keyCounts.active").value(0));
        fixtures.get("/api/v1/admin/apps", ADMIN_KEY).andExpect(jsonPath("$[*].id", hasItem(id)));
    }

    @Test
    void storesOnlyTheSha256OfTheApiKey() throws Exception {
        var app = fixtures.registerApp();
        assertThat(jdbc.sql("select api_key_hash from application where id = ?").param(app.id())
                .query(String.class).single()).isEqualTo(Sha2.SHA_256.hex(Bytes.utf8(app.apiKey())));
        assertThat(jdbc.sql("select count(*) from application where api_key_hash = ? or api_key_prefix = ?")
                .params(app.apiKey(), app.apiKey()).query(Long.class).single()).isZero();
    }

    @Test
    void namesAreUniqueIgnoringCaseAndSurroundingSpaces() throws Exception {
        String name = "Billing-" + UUID.randomUUID();
        fixtures.post("/api/v1/admin/apps", ADMIN_KEY, json("{'name':'%s','owner':'t'}".formatted(name)))
                .andExpect(status().isCreated());
        fixtures.post("/api/v1/admin/apps", ADMIN_KEY, json("{'name':'  %s ','owner':'t'}".formatted(name.toLowerCase())))
                .andExpect(status().isConflict())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.code").value("CONFLICT"));
    }

    @Test
    void blankNameIsInvalid() throws Exception {
        fixtures.post("/api/v1/admin/apps", ADMIN_KEY, json("{'name':'  ','owner':'t'}"))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_REQUEST"));
    }

    @Test
    void unknownApplicationIs404() throws Exception {
        fixtures.get("/api/v1/admin/apps/" + UUID.randomUUID(), ADMIN_KEY)
                .andExpect(status().isNotFound()).andExpect(jsonPath("$.code").value("APPLICATION_NOT_FOUND"));
    }

    @Test
    void adminApiNeedsTheAdminKey() throws Exception {
        var app = fixtures.registerApp();
        for (String key : Arrays.asList(null, "wrong", app.apiKey())) {
            fixtures.get("/api/v1/admin/apps", key)
                    .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.code").value("UNAUTHORIZED"));
        }
    }
}
```

- [ ] **Step 2: Run them to see them fail.** Run `mvn -B -pl caas-server -am test -Dtest='ApiKeysTest,AdminApplicationApiTest' -Dsurefire.failIfNoSpecifiedTests=false`. Expected: compilation failure.
- [ ] **Step 3: Implement the types and endpoints listed in Interfaces.**
- [ ] **Step 4: Run them to see them pass,** with the same command. Expected: `BUILD SUCCESS`.
- [ ] **Step 5: Commit:** `git add caas-server && git commit -m "feat(caas-server): admin API for applications with API-key auth" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"`

---

### Task 8: Admin API for keys: create, list, get, rotate, disable and enable

**Files:**
- Create: `caas-server/src/main/java/com/org/learning/caas/server/service/KeyService.java`, `api/KeyView.java`, `api/admin/AdminKeyController.java`
- Modify: `api/admin/AdminDtos.java`
- Modify (test): `support/ApiFixtures.java`
- Test: `api/AdminKeyApiTest.java`

**Interfaces:**
- Consumes: `CryptoKeyRepository` and `ApplicationService.require` (Tasks 6 and 7), `MasterKey` (Task 5), `AliasGenerator` (Task 4), `KeyLifecycle`, `KeyProfile` and `Environment` (Task 3).
- Produces:
  - `KeyService`:
    - `KeyRecord create(UUID applicationId, String profileCode, String environmentName, Integer validityYears, String description)`. Validity must be 1 or 2, otherwise `INVALID_REQUEST`. The material is `Bytes.random(profile.materialLength())`, wrapped with `MasterKey.wrap`, storing `masterKey.alias()`.
    - `List<KeyRecord> list(UUID applicationId, String environment, String status, String profile)`. Blank filters are ignored, and unknown values give `INVALID_REQUEST`.
    - `KeyRecord get(String alias)`, which throws `KEY_NOT_FOUND`.
    - `KeyRecord rotate(String alias, Integer validityYears)`, which returns the new key.
    - `KeyRecord disable(String alias)` and `KeyRecord enable(String alias)`.
    - `String chainHead(String alias)`, which follows `rotatedTo` to the end of the chain.
    - `byte[] material(KeyRecord key)`, which uses `MasterKey.unwrap`.
    - `Instant now()`, truncated to milliseconds.
  - Rotation, in a single `@Transactional` method:
    - the old key must be Active; otherwise the error is Grace → `CONFLICT`, Disabled → `KEY_DISABLED`, Expired → `KEY_EXPIRED`;
    - insert the new key, with the same application, profile and environment, `effectiveAt = now`, `rotatedFrom = old`, and validity taken from the request or else the old key's;
    - then `markRotated`; `false` throws `CONFLICT` and rolls back.
  - `record KeyView(String alias, UUID applicationId, String profile, String format, List<String> usage, String status, boolean rotationDue, String environment, String description, Instant effectiveAt, Instant expiresAt, int validityYears, String rotatedFrom, String rotatedTo, Instant rotatedAt, Instant createdAt, Instant updatedAt)` with `static KeyView from(KeyRecord key, Instant now)`.
  - `AdminDtos` gains `CreateKeyRequest(String profile, String environment, Integer validityYears, String description)` and `RotateKeyRequest(Integer validityYears)`.
  - Endpoints:
    - `POST /api/v1/admin/apps/{appId}/keys` → 201;
    - `GET /api/v1/admin/apps/{appId}/keys?environment=&status=&profile=`;
    - `GET /api/v1/admin/keys/{alias}`;
    - `POST /api/v1/admin/keys/{alias}/rotate` (optional body) → 201 with the new key;
    - `POST /api/v1/admin/keys/{alias}/disable` and `/enable` → 200.
  - Applications report key counts through `KeyCounts.of`.
  - `ApiFixtures` gains `String createKey(UUID appId, String profile, String environment, int validityYears)` and `String rotate(String alias)`. Both return an alias.

- [ ] **Step 1: Write the failing test**

```java
class AdminKeyApiTest extends IntegrationTest {
    String keys(UUID app) { return "/api/v1/admin/apps/" + app + "/keys"; }

    @Test
    void createReturnsTheInventoryFields() throws Exception {
        var app = fixtures.registerApp();
        fixtures.post(keys(app.id()), ADMIN_KEY,
                        json("{'profile':'JWE-A256KW','environment':'PROD','validityYears':2,'description':'pii'}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.alias").value(matchesPattern("\\d{17}")))
                .andExpect(jsonPath("$.applicationId").value(app.id().toString()))
                .andExpect(jsonPath("$.profile").value("JWE-A256KW"))
                .andExpect(jsonPath("$.format").value("AES 256"))
                .andExpect(jsonPath("$.usage", contains("ENCRYPT", "DECRYPT")))
                .andExpect(jsonPath("$.status").value("ACTIVE"))
                .andExpect(jsonPath("$.rotationDue").value(false))
                .andExpect(jsonPath("$.environment").value("PROD"))
                .andExpect(jsonPath("$.effectiveAt").value("2026-12-09T12:00:00Z"))
                .andExpect(jsonPath("$.expiresAt").value("2028-12-09T12:00:00Z"))
                .andExpect(jsonPath("$.validityYears").value(2));
    }

    @Test
    void responsesNeverContainKeyMaterial() throws Exception {
        var app = fixtures.registerApp();
        String alias = fixtures.createKey(app.id(), "HMAC-SHA256", "DEV", 1);
        byte[] wrapped = jdbc.sql("select wrapped_material from crypto_key where alias = ?").param(alias)
                .query(byte[].class).single();
        String body = fixtures.get("/api/v1/admin/keys/" + alias, ADMIN_KEY).andReturn().getResponse().getContentAsString();
        assertThat(body).doesNotContain(Base64.getEncoder().encodeToString(wrapped)).doesNotContain(Bytes.hex(wrapped))
                .doesNotContain("wrappedMaterial").doesNotContain("masterKeyAlias");
    }

    @Test
    void rejectsUnknownProfileEnvironmentAndValidity() throws Exception {
        var app = fixtures.registerApp();
        for (String body : List.of("{'profile':'AES-ECB','environment':'DEV','validityYears':1}",
                "{'profile':'JWE-A256KW','environment':'QA','validityYears':1}",
                "{'profile':'JWE-A256KW','environment':'DEV','validityYears':3}")) {
            fixtures.post(keys(app.id()), ADMIN_KEY, json(body))
                    .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_REQUEST"));
        }
    }

    @Test
    void listFiltersAndSortsNewestFirst() throws Exception {
        var app = fixtures.registerApp();
        String devAes = fixtures.createKey(app.id(), "JWE-A256KW", "DEV", 2);
        String prodHmac = fixtures.createKey(app.id(), "HMAC-SHA256", "PROD", 2);
        String prodAes = fixtures.createKey(app.id(), "JWE-A256KW", "PROD", 2);
        fixtures.get(keys(app.id()), ADMIN_KEY).andExpect(jsonPath("$[*].alias", contains(prodAes, prodHmac, devAes)));
        fixtures.get(keys(app.id()) + "?environment=PROD", ADMIN_KEY).andExpect(jsonPath("$[*].alias", contains(prodAes, prodHmac)));
        fixtures.get(keys(app.id()) + "?profile=HMAC-SHA256", ADMIN_KEY).andExpect(jsonPath("$[*].alias", contains(prodHmac)));
        fixtures.get(keys(app.id()) + "?status=GRACE", ADMIN_KEY).andExpect(jsonPath("$", hasSize(0)));
    }

    @Test
    void rotateCreatesANewAliasAndLeavesTheOldInGraceUntilItsOwnExpiry() throws Exception {
        var app = fixtures.registerApp();
        String old = fixtures.createKey(app.id(), "JWE-A256KW", "PROD", 2);
        clock.advance(Duration.ofDays(400));
        fixtures.post("/api/v1/admin/keys/" + old + "/rotate", ADMIN_KEY, json("{'validityYears':1}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.alias").value(not(old)))
                .andExpect(jsonPath("$.status").value("ACTIVE"))
                .andExpect(jsonPath("$.profile").value("JWE-A256KW"))
                .andExpect(jsonPath("$.environment").value("PROD"))
                .andExpect(jsonPath("$.rotatedFrom").value(old))
                .andExpect(jsonPath("$.effectiveAt").value("2028-01-13T12:00:00Z"))
                .andExpect(jsonPath("$.expiresAt").value("2029-01-13T12:00:00Z"));
        fixtures.get("/api/v1/admin/keys/" + old, ADMIN_KEY)
                .andExpect(jsonPath("$.status").value("GRACE"))
                .andExpect(jsonPath("$.rotatedTo").value(matchesPattern("\\d{17}")))
                .andExpect(jsonPath("$.expiresAt").value("2028-12-09T12:00:00Z"));
    }

    @Test
    void rotateWithoutABodyKeepsTheOldValidity() throws Exception {
        var app = fixtures.registerApp();
        String old = fixtures.createKey(app.id(), "HMAC-SHA512", "UAT", 1);
        mvc.perform(post("/api/v1/admin/keys/" + old + "/rotate").header("X-API-Key", ADMIN_KEY))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.expiresAt").value("2027-12-09T12:00:00Z"));
    }

    @Test
    void onlyActiveKeysRotate() throws Exception {
        var app = fixtures.registerApp();
        String rotated = fixtures.createKey(app.id(), "JWE-A256KW", "DEV", 2);
        fixtures.rotate(rotated);
        fixtures.post("/api/v1/admin/keys/" + rotated + "/rotate", ADMIN_KEY, "{}")
                .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("CONFLICT"));
        String disabled = fixtures.createKey(app.id(), "JWE-A256KW", "DEV", 2);
        fixtures.post("/api/v1/admin/keys/" + disabled + "/disable", ADMIN_KEY, "{}");
        fixtures.post("/api/v1/admin/keys/" + disabled + "/rotate", ADMIN_KEY, "{}")
                .andExpect(jsonPath("$.code").value("KEY_DISABLED"));
        String expiring = fixtures.createKey(app.id(), "JWE-A256KW", "DEV", 1);
        clock.advance(Duration.ofDays(366));
        fixtures.post("/api/v1/admin/keys/" + expiring + "/rotate", ADMIN_KEY, "{}")
                .andExpect(jsonPath("$.code").value("KEY_EXPIRED"));
    }

    @Test
    void concurrentRotationsHaveExactlyOneWinner() throws Exception {
        var app = fixtures.registerApp();
        String alias = fixtures.createKey(app.id(), "JWE-A256KW", "DEV", 2);
        CountDownLatch start = new CountDownLatch(1);
        Callable<Integer> rotate = () -> {
            start.await();
            return fixtures.post("/api/v1/admin/keys/" + alias + "/rotate", ADMIN_KEY, "{}").andReturn().getResponse().getStatus();
        };
        ExecutorService pool = Executors.newFixedThreadPool(2);
        Future<Integer> a = pool.submit(rotate), b = pool.submit(rotate);
        start.countDown();
        assertThat(List.of(a.get(), b.get())).containsExactlyInAnyOrder(201, 409);
        assertThat(jdbc.sql("select count(*) from crypto_key where rotated_from = ?").param(alias)
                .query(Long.class).single()).isEqualTo(1L);
        pool.shutdown();
    }

    @Test
    void disableEnableAndExpiryWins() throws Exception {
        var app = fixtures.registerApp();
        String alias = fixtures.createKey(app.id(), "JWE-A128KW", "SIT", 1);
        clock.advance(Duration.ofDays(1));
        fixtures.post("/api/v1/admin/keys/" + alias + "/disable", ADMIN_KEY, "{}")
                .andExpect(jsonPath("$.status").value("DISABLED"))
                .andExpect(jsonPath("$.updatedAt").value("2026-12-10T12:00:00Z"));
        fixtures.post("/api/v1/admin/keys/" + alias + "/enable", ADMIN_KEY, "{}").andExpect(jsonPath("$.status").value("ACTIVE"));
        fixtures.post("/api/v1/admin/keys/" + alias + "/disable", ADMIN_KEY, "{}");
        clock.advance(Duration.ofDays(366));
        fixtures.post("/api/v1/admin/keys/" + alias + "/enable", ADMIN_KEY, "{}").andExpect(jsonPath("$.status").value("EXPIRED"));
    }

    @Test
    void applicationCountsKeysByStatus() throws Exception {
        var app = fixtures.registerApp();
        String a = fixtures.createKey(app.id(), "JWE-A256KW", "DEV", 2);
        String b = fixtures.createKey(app.id(), "JWE-A256KW", "DEV", 2);
        fixtures.createKey(app.id(), "JWE-A256KW", "DEV", 1);
        fixtures.rotate(a);
        fixtures.post("/api/v1/admin/keys/" + b + "/disable", ADMIN_KEY, "{}");
        clock.advance(Duration.ofDays(300));
        fixtures.get("/api/v1/admin/apps/" + app.id(), ADMIN_KEY)
                .andExpect(jsonPath("$.keyCounts.active").value(2))
                .andExpect(jsonPath("$.keyCounts.grace").value(1))
                .andExpect(jsonPath("$.keyCounts.disabled").value(1))
                .andExpect(jsonPath("$.keyCounts.expired").value(0))
                .andExpect(jsonPath("$.keyCounts.rotationDue").value(1));
    }

    @Test
    void unknownKeyIs404() throws Exception {
        fixtures.get("/api/v1/admin/keys/19990101000000000", ADMIN_KEY)
                .andExpect(status().isNotFound()).andExpect(jsonPath("$.code").value("KEY_NOT_FOUND"));
    }
}
```

- [ ] **Step 2: Run it to see it fail.** Run `mvn -B -pl caas-server -am test -Dtest=AdminKeyApiTest -Dsurefire.failIfNoSpecifiedTests=false`. Expected: compilation failure.
- [ ] **Step 3: Implement `KeyService`, `KeyView` and `AdminKeyController`,** extend `AdminDtos` and `ApiFixtures`, and fill in application key counts.
- [ ] **Step 4: Run all the module's tests:** `mvn -B -pl caas-server -am verify`. Expected: `BUILD SUCCESS`.
- [ ] **Step 5: Commit:** `git add caas-server && git commit -m "feat(caas-server): admin API for keys with rotation and grace" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"`

---

### Task 9: Crypto API: encrypt, decrypt, reencrypt, and an app reading its own keys

**Files:**
- Create: `caas-server/src/main/java/com/org/learning/caas/server/service/CryptoService.java`, `api/Base64Fields.java`, `api/crypto/CryptoDtos.java`, `api/crypto/CryptoController.java`, `api/crypto/AppKeyController.java`
- Modify (test): `support/ApiFixtures.java`
- Test: `api/EncryptDecryptApiTest.java`

**Interfaces:**
- Consumes: `KeyService` (`get`, `chainHead`, `material`, `now`, `list`), `CaasJwe`, `JweHeader`, `JoseCrypto`, `KeyLifecycle`, and the `ApiKeyInterceptor.CALLER` attribute.
- Produces:
  - `CryptoService`:
    - `CaasJwe encrypt(Application caller, String alias, byte[] plaintext, byte[] aad)`;
    - `Opened decrypt(Application caller, String ciphertextToken, byte[] aad)`;
    - `CaasJwe reencrypt(Application caller, String ciphertextToken, byte[] aad, String targetAlias)`;
    - `List<Object> decode(String token)`: `[JweHeader, "hex:<encrypted key>", "hex:<iv>", "hex:<ciphertext>", "hex:<tag>"]`, with no key and no database lookup.
    - `record Opened(String alias, byte[] bytes)`.
  - The rule for every operation, checked in order:
    - the alias is missing or belongs to another app → `KEY_NOT_FOUND`;
    - the profile's usage is wrong → `WRONG_KEY_USAGE`;
    - `!KeyLifecycle.allows(status, direction)` → Grace gives `KEY_ROTATED` with property `replacementAlias = keyService.chainHead(alias)`, Expired gives `KEY_EXPIRED`, Disabled gives `KEY_DISABLED`.
  - Encryption calls `JoseCrypto.encrypt(new JweHeader(profile.joseAlg(), "A256GCM", alias, "caas-ciphertext"), material, plaintext, aad)`.
  - Decryption parses with `CaasJwe.parse`, then checks in this order:
    - `typ` is `caas-ciphertext`, otherwise `INVALID_REQUEST`;
    - the three rules above;
    - `alg` and `enc` equal what the key's profile produces, otherwise `DECRYPTION_FAILED`;
    - then `JoseCrypto.decrypt`.
  - The unwrapped key material is zeroed after use.
  - A crypto-core `CryptoException` during decryption becomes `DECRYPTION_FAILED`. `reencrypt` decrypts as the source, then encrypts under the target, which is `targetAlias` or else `chainHead(source)`, checked with PROTECT and `ENCRYPT_DECRYPT`.
  - `final class Base64Fields`:
    - `static final int MAX_BYTES = 1_048_576`;
    - `static byte[] required(String field, String value)`: null → `INVALID_REQUEST` "`<field>` is required"; bad base64 → "`<field>` is not valid base64"; too big → "`<field>` exceeds 1048576 bytes";
    - `static byte[] optional(String field, String value)`: null becomes an empty array;
    - `static String encode(byte[] bytes)`.
  - `CryptoDtos`, with nested records:
    - `EncryptRequest(String keyAlias, String plaintext, String aad)`;
    - `DecryptRequest(String ciphertext, String aad)`;
    - `ReencryptRequest(String ciphertext, String aad, String targetKeyAlias)`;
    - `CiphertextResponse(String keyAlias, String ciphertext)`;
    - `PlaintextResponse(String keyAlias, String plaintext)`;
    - `DecodeRequest(String token)` and `DecodeResponse(List<Object> decoded)`.
  - Endpoints:
    - `POST /api/v1/crypto/encrypt`, `/decrypt`, `/reencrypt` and `/decode` → 200;
    - `GET /api/v1/keys` → `List<KeyView>`;
    - `GET /api/v1/keys/{alias}` → `KeyView` (another app's alias gives 404).
  - The caller is read with `@RequestAttribute(ApiKeyInterceptor.CALLER) Application caller`.
  - `ApiFixtures` gains:
    - `String encrypt(App app, String alias, String plaintextB64)`, which expects 200 and returns the token;
    - `static String tamper(String token)`, which swaps the character 5 places from the end (`A`↔`B`, anything else becomes `A`). The last base64url character can carry only padding bits, so changing it may not change the payload.

- [ ] **Step 1: Write the failing test**

```java
class EncryptDecryptApiTest extends IntegrationTest {
    ResultActions decrypt(ApiFixtures.App app, String token, String aad) throws Exception {
        String body = aad == null ? "{'ciphertext':'%s'}".formatted(token) : "{'ciphertext':'%s','aad':'%s'}".formatted(token, aad);
        return fixtures.post("/api/v1/crypto/decrypt", app.apiKey(), json(body));
    }

    static String withHeader(CaasJwe jwe, JweHeader header) {
        return new CaasJwe(header.encode(), jwe.encryptedKey(), jwe.iv(), jwe.ciphertext(), jwe.tag()).compact();
    }

    @Test
    void dataKeyTokenIsRefusedByDecrypt() throws Exception {
        var app = fixtures.registerApp();
        String alias = fixtures.createKey(app.id(), "JWE-A256KW", "DEV", 1);
        String dek = withHeader(CaasJwe.parse(fixtures.encrypt(app, alias, "aGVsbG8=")),
                new JweHeader("A256KW", "A256GCM", alias, "caas-dek"));
        decrypt(app, dek, null).andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_REQUEST"));
    }

    @Test
    void decodeShowsTheFivePartsWithoutAKey() throws Exception {
        var app = fixtures.registerApp();
        String alias = fixtures.createKey(app.id(), "JWE-A256KW", "DEV", 1);
        String token = fixtures.encrypt(app, alias, "aGVsbG8=");
        fixtures.post("/api/v1/crypto/decode", app.apiKey(), json("{'token':'%s'}".formatted(token)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.decoded[0].alg").value("A256KW"))
                .andExpect(jsonPath("$.decoded[0].enc").value("A256GCM"))
                .andExpect(jsonPath("$.decoded[0].kid").value(alias))
                .andExpect(jsonPath("$.decoded[0].typ").value("caas-ciphertext"))
                .andExpect(jsonPath("$.decoded[1]").value(matchesPattern("hex:[0-9a-f]{80}")))
                .andExpect(jsonPath("$.decoded[2]").value(matchesPattern("hex:[0-9a-f]{24}")))
                .andExpect(jsonPath("$.decoded[3]").value(matchesPattern("hex:[0-9a-f]{10}")))
                .andExpect(jsonPath("$.decoded[4]").value(matchesPattern("hex:[0-9a-f]{32}")));
    }

    @ParameterizedTest
    @ValueSource(strings = {"JWE-A128KW", "JWE-A256KW"})
    void roundTripsEveryEncryptionProfile(String profile) throws Exception {
        var app = fixtures.registerApp();
        String alias = fixtures.createKey(app.id(), profile, "DEV", 1);
        String token = JsonPath.read(fixtures.post("/api/v1/crypto/encrypt", app.apiKey(),
                        json("{'keyAlias':'%s','plaintext':'aGVsbG8=','aad':'Y3R4'}".formatted(alias)))
                .andExpect(status().isOk()).andExpect(jsonPath("$.keyAlias").value(alias))
                .andReturn().getResponse().getContentAsString(), "$.ciphertext");
        assertThat(token.split("\\.", -1)).hasSize(5);
        assertThat(CaasJwe.parse(token).header()).isEqualTo(new JweHeader(
                profile.substring(4), "A256GCM", alias, "caas-ciphertext"));
        decrypt(app, token, "Y3R4").andExpect(status().isOk())
                .andExpect(jsonPath("$.keyAlias").value(alias)).andExpect(jsonPath("$.plaintext").value("aGVsbG8="));
    }

    @Test
    void emptyPlaintextRoundTrips() throws Exception {
        var app = fixtures.registerApp();
        String token = fixtures.encrypt(app, fixtures.createKey(app.id(), "JWE-A256KW", "DEV", 1), "");
        decrypt(app, token, null).andExpect(status().isOk()).andExpect(jsonPath("$.plaintext").value(""));
    }

    @Test
    void wrongAadTamperedPayloadOrEditedHeaderIs422() throws Exception {
        var app = fixtures.registerApp();
        String k1 = fixtures.createKey(app.id(), "JWE-A256KW", "DEV", 1);
        String k2 = fixtures.createKey(app.id(), "JWE-A256KW", "DEV", 1);
        String token = fixtures.encrypt(app, k1, "aGVsbG8=");
        CaasJwe jwe = CaasJwe.parse(token);
        String relabelled = withHeader(jwe, new JweHeader("A256KW", "A256GCM", k2, "caas-ciphertext"));
        String wrongAlg = withHeader(jwe, new JweHeader("A128KW", "A256GCM", k1, "caas-ciphertext"));
        for (ResultActions r : List.of(decrypt(app, token, "b3RoZXI="), decrypt(app, ApiFixtures.tamper(token), null),
                decrypt(app, relabelled, null), decrypt(app, wrongAlg, null))) {
            r.andExpect(status().isUnprocessableEntity()).andExpect(jsonPath("$.code").value("DECRYPTION_FAILED"));
        }
    }

    @Test
    void anotherApplicationsKeyIs404() throws Exception {
        var owner = fixtures.registerApp();
        var other = fixtures.registerApp();
        String alias = fixtures.createKey(owner.id(), "JWE-A256KW", "DEV", 1);
        String token = fixtures.encrypt(owner, alias, "aGVsbG8=");
        fixtures.post("/api/v1/crypto/encrypt", other.apiKey(), json("{'keyAlias':'%s','plaintext':'aGVsbG8='}".formatted(alias)))
                .andExpect(status().isNotFound()).andExpect(jsonPath("$.code").value("KEY_NOT_FOUND"));
        decrypt(other, token, null).andExpect(status().isNotFound());
        fixtures.get("/api/v1/keys/" + alias, other.apiKey()).andExpect(status().isNotFound());
    }

    @Test
    void hmacKeyCannotEncrypt() throws Exception {
        var app = fixtures.registerApp();
        String alias = fixtures.createKey(app.id(), "HMAC-SHA256", "DEV", 1);
        fixtures.post("/api/v1/crypto/encrypt", app.apiKey(), json("{'keyAlias':'%s','plaintext':'aGVsbG8='}".formatted(alias)))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("WRONG_KEY_USAGE"));
    }

    @Test
    void graceKeyDecryptsButRefusesToEncryptNamingTheNewAlias() throws Exception {
        var app = fixtures.registerApp();
        String old = fixtures.createKey(app.id(), "JWE-A256KW", "PROD", 2);
        String token = fixtures.encrypt(app, old, "aGVsbG8=");
        String fresh = fixtures.rotate(old);
        decrypt(app, token, null).andExpect(status().isOk()).andExpect(jsonPath("$.plaintext").value("aGVsbG8="));
        fixtures.post("/api/v1/crypto/encrypt", app.apiKey(), json("{'keyAlias':'%s','plaintext':'aGVsbG8='}".formatted(old)))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("KEY_ROTATED"))
                .andExpect(jsonPath("$.replacementAlias").value(fresh));
        fixtures.get("/api/v1/keys/" + old, app.apiKey()).andExpect(jsonPath("$.rotatedTo").value(fresh));
        fixtures.get("/api/v1/keys", app.apiKey()).andExpect(jsonPath("$[*].alias", hasItems(old, fresh)));
    }

    @Test
    void graceEndsAtTheOldKeysExpiry() throws Exception {
        var app = fixtures.registerApp();
        String old = fixtures.createKey(app.id(), "JWE-A256KW", "PROD", 1);
        String token = fixtures.encrypt(app, old, "aGVsbG8=");
        clock.advance(Duration.ofDays(100));
        String fresh = fixtures.rotate(old);
        clock.set(Instant.parse("2027-12-09T12:00:00Z"));
        decrypt(app, token, null).andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("KEY_EXPIRED"));
        fixtures.encrypt(app, fresh, "aGVsbG8=");
    }

    @Test
    void disabledKeyRefusesEncryptAndDecrypt() throws Exception {
        var app = fixtures.registerApp();
        String alias = fixtures.createKey(app.id(), "JWE-A256KW", "DEV", 1);
        String token = fixtures.encrypt(app, alias, "aGVsbG8=");
        fixtures.post("/api/v1/admin/keys/" + alias + "/disable", ADMIN_KEY, "{}");
        decrypt(app, token, null).andExpect(jsonPath("$.code").value("KEY_DISABLED"));
        fixtures.post("/api/v1/crypto/encrypt", app.apiKey(), json("{'keyAlias':'%s','plaintext':''}".formatted(alias)))
                .andExpect(jsonPath("$.code").value("KEY_DISABLED"));
    }

    @Test
    void reencryptFollowsTheChainToItsActiveEnd() throws Exception {
        var app = fixtures.registerApp();
        String a = fixtures.createKey(app.id(), "JWE-A256KW", "PROD", 2);
        String token = fixtures.encrypt(app, a, "aGVsbG8=");
        String c = fixtures.rotate(fixtures.rotate(a));
        String moved = JsonPath.read(fixtures.post("/api/v1/crypto/reencrypt", app.apiKey(),
                        json("{'ciphertext':'%s'}".formatted(token)))
                .andExpect(jsonPath("$.keyAlias").value(c)).andReturn().getResponse().getContentAsString(), "$.ciphertext");
        decrypt(app, moved, null).andExpect(jsonPath("$.plaintext").value("aGVsbG8="));
    }

    @Test
    void reencryptToAnExplicitTargetChecksUsageAndOwnership() throws Exception {
        var app = fixtures.registerApp();
        var other = fixtures.registerApp();
        String token = fixtures.encrypt(app, fixtures.createKey(app.id(), "JWE-A256KW", "DEV", 1), "aGVsbG8=");
        String aes128 = fixtures.createKey(app.id(), "JWE-A128KW", "DEV", 1);
        String hmac = fixtures.createKey(app.id(), "HMAC-SHA256", "DEV", 1);
        String foreign = fixtures.createKey(other.id(), "JWE-A256KW", "DEV", 1);
        String body = "{'ciphertext':'%s','targetKeyAlias':'%s'}";
        fixtures.post("/api/v1/crypto/reencrypt", app.apiKey(), json(body.formatted(token, aes128))).andExpect(jsonPath("$.keyAlias").value(aes128));
        fixtures.post("/api/v1/crypto/reencrypt", app.apiKey(), json(body.formatted(token, hmac))).andExpect(jsonPath("$.code").value("WRONG_KEY_USAGE"));
        fixtures.post("/api/v1/crypto/reencrypt", app.apiKey(), json(body.formatted(token, foreign))).andExpect(status().isNotFound());
    }

    @Test
    void invalidBase64NamesTheField() throws Exception {
        var app = fixtures.registerApp();
        String alias = fixtures.createKey(app.id(), "JWE-A256KW", "DEV", 1);
        fixtures.post("/api/v1/crypto/encrypt", app.apiKey(), json("{'keyAlias':'%s','plaintext':'not base64!'}".formatted(alias)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INVALID_REQUEST"))
                .andExpect(jsonPath("$.detail", containsString("plaintext")));
    }

    @Test
    void payloadsAreCappedAtOneMebibyte() throws Exception {
        var app = fixtures.registerApp();
        String alias = fixtures.createKey(app.id(), "JWE-A256KW", "DEV", 1);
        String body = "{'keyAlias':'%s','plaintext':'%s'}";
        fixtures.post("/api/v1/crypto/encrypt", app.apiKey(), json(body.formatted(alias,
                Base64.getEncoder().encodeToString(new byte[1_048_576])))).andExpect(status().isOk());
        fixtures.post("/api/v1/crypto/encrypt", app.apiKey(), json(body.formatted(alias,
                Base64.getEncoder().encodeToString(new byte[1_048_577])))).andExpect(status().isBadRequest());
    }

    @Test
    void malformedTokenIs400() throws Exception {
        decrypt(fixtures.registerApp(), "vault:v1:abc", null)
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_REQUEST"));
    }

    @Test
    void cryptoApiNeedsAnApplicationKey() throws Exception {
        for (String key : Arrays.asList(null, ADMIN_KEY)) {
            fixtures.post("/api/v1/crypto/encrypt", key, json("{'keyAlias':'19990000000000001','plaintext':''}"))
                    .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.code").value("UNAUTHORIZED"));
        }
    }
}
```

- [ ] **Step 2: Run it to see it fail.** Run `mvn -B -pl caas-server -am test -Dtest=EncryptDecryptApiTest -Dsurefire.failIfNoSpecifiedTests=false`. Expected: compilation failure.
- [ ] **Step 3: Implement the types and endpoints listed in Interfaces.**
- [ ] **Step 4: Run all the module's tests:** `mvn -B -pl caas-server -am verify`. Expected: `BUILD SUCCESS`.
- [ ] **Step 5: Commit:** `git add caas-server && git commit -m "feat(caas-server): encrypt, decrypt and reencrypt with grace enforcement" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"`

---

### Task 10: Crypto API: sign/verify, data keys and hash

**Files:**
- Modify: `caas-server/src/main/java/com/org/learning/caas/server/service/CryptoService.java`, `api/crypto/CryptoDtos.java`, `api/crypto/CryptoController.java`
- Create: `api/crypto/DataKeyController.java`
- Test: `api/SignDataKeyHashApiTest.java`

**Interfaces:**
- Consumes: the Task 9 rules and helpers, `KeyProfile.mac`, `AesKeyWrap` and `HashAlgorithm`.
- Produces:
  - `CryptoService` methods:
    - `CaasJws sign(Application caller, String alias, byte[] message)`;
    - `Verified verify(Application caller, byte[] message, String signatureToken)`;
    - `DataKey generateDataKey(Application caller, String alias, Integer keyBits)`: null means 256; other than 128 or 256 is `INVALID_REQUEST`; the DEK is `Bytes.random(bits / 8)`, returned with its `caas-dek` JWE;
    - `Opened decryptDataKey(Application caller, String encryptedKeyToken)`;
    - `CaasJwe rewrapDataKey(Application caller, String encryptedKeyToken, String targetAlias)`;
    - `byte[] hash(String algorithm, byte[] data)`.
  - Records `Verified(String alias, boolean valid)` and `DataKey(String alias, byte[] plaintextKey, CaasJwe encryptedKey)`.
  - Verifying uses `MacFunction.verify`, which is constant-time. A mismatch is `valid: false`, not an error.
  - `sign` returns `JoseCrypto.sign(new JwsHeader(profile.joseAlg(), alias, "caas-sig"), mac, message)`. `verify` parses with `CaasJws.parse`, applies the key rules, and answers `valid: false` when the header `alg` isn't the key's.
  - A data key is `JoseCrypto.encrypt(new JweHeader("A256KW", "A256GCM", alias, "caas-dek"), kek, dek, new byte[0])`. `datakey/decrypt` and `datakey/rewrap` accept only `typ` `caas-dek`, otherwise `INVALID_REQUEST`. After the key rules, a header `alg` or `enc` other than the key's is `DECRYPTION_FAILED`.
  - `CryptoDtos` gains:
    - `SignRequest(String keyAlias, String message)` and `SignatureResponse(String keyAlias, String signature)`;
    - `VerifyRequest(String message, String signature)` and `VerifyResponse(String keyAlias, boolean valid)`;
    - `DataKeyRequest(String keyAlias, Integer keyBits)` and `DataKeyResponse(String keyAlias, String plaintextKey, String encryptedKey)`;
    - `DataKeyDecryptRequest(String encryptedKey)` and `DataKeyPlaintextResponse(String keyAlias, String plaintextKey)`;
    - `DataKeyRewrapRequest(String encryptedKey, String targetKeyAlias)` and `EncryptedDataKeyResponse(String keyAlias, String encryptedKey)`;
    - `HashRequest(String algorithm, String data)` and `HashResponse(String algorithm, String digest)`, where `digest` is lowercase hex and `algorithm` is the display name.
  - Endpoints:
    - `POST /api/v1/crypto/sign`, `/verify` and `/hash`;
    - `POST /api/v1/crypto/datakey`, `/datakey/decrypt` and `/datakey/rewrap`.

- [ ] **Step 1: Write the failing test**

```java
class SignDataKeyHashApiTest extends IntegrationTest {
    String read(ResultActions r, String path) throws Exception { return JsonPath.read(r.andReturn().getResponse().getContentAsString(), path); }

    @ParameterizedTest
    @ValueSource(strings = {"HMAC-SHA256", "HMAC-SHA384", "HMAC-SHA512"})
    void signsAndVerifies(String profile) throws Exception {
        var app = fixtures.registerApp();
        String alias = fixtures.createKey(app.id(), profile, "DEV", 1);
        String sig = read(fixtures.post("/api/v1/crypto/sign", app.apiKey(),
                json("{'keyAlias':'%s','message':'aGVsbG8='}".formatted(alias))).andExpect(status().isOk()), "$.signature");
        assertThat(sig).contains("..");
        assertThat(CaasJws.parse(sig).header()).isEqualTo(new JwsHeader("HS" + profile.substring(8), alias, "caas-sig"));
        fixtures.post("/api/v1/crypto/verify", app.apiKey(), json("{'message':'aGVsbG8=','signature':'%s'}".formatted(sig)))
                .andExpect(jsonPath("$.valid").value(true)).andExpect(jsonPath("$.keyAlias").value(alias));
        fixtures.post("/api/v1/crypto/verify", app.apiKey(), json("{'message':'aGVsbG8h','signature':'%s'}".formatted(sig)))
                .andExpect(status().isOk()).andExpect(jsonPath("$.valid").value(false));
    }

    @Test
    void graceKeyVerifiesButRefusesToSign() throws Exception {
        var app = fixtures.registerApp();
        String old = fixtures.createKey(app.id(), "HMAC-SHA256", "PROD", 2);
        String sig = read(fixtures.post("/api/v1/crypto/sign", app.apiKey(), json("{'keyAlias':'%s','message':''}".formatted(old))), "$.signature");
        fixtures.rotate(old);
        fixtures.post("/api/v1/crypto/verify", app.apiKey(), json("{'message':'','signature':'%s'}".formatted(sig)))
                .andExpect(jsonPath("$.valid").value(true));
        fixtures.post("/api/v1/crypto/sign", app.apiKey(), json("{'keyAlias':'%s','message':''}".formatted(old)))
                .andExpect(jsonPath("$.code").value("KEY_ROTATED"));
    }

    @Test
    void encryptionKeyCannotSignAndHmacKeyCannotWrap() throws Exception {
        var app = fixtures.registerApp();
        String aes = fixtures.createKey(app.id(), "JWE-A256KW", "DEV", 1);
        String hmac = fixtures.createKey(app.id(), "HMAC-SHA256", "DEV", 1);
        fixtures.post("/api/v1/crypto/sign", app.apiKey(), json("{'keyAlias':'%s','message':''}".formatted(aes)))
                .andExpect(jsonPath("$.code").value("WRONG_KEY_USAGE"));
        fixtures.post("/api/v1/crypto/datakey", app.apiKey(), json("{'keyAlias':'%s'}".formatted(hmac)))
                .andExpect(jsonPath("$.code").value("WRONG_KEY_USAGE"));
    }

    @Test
    void dataKeysAre256BitsByDefaultOr128AndNothingElse() throws Exception {
        var app = fixtures.registerApp();
        String kek = fixtures.createKey(app.id(), "AES256-KW", "PROD", 2);
        var dflt = fixtures.post("/api/v1/crypto/datakey", app.apiKey(), json("{'keyAlias':'%s'}".formatted(kek))).andExpect(status().isOk());
        assertThat(Base64.getDecoder().decode(read(dflt, "$.plaintextKey"))).hasSize(32);
        CaasJwe wrapped = CaasJwe.parse(read(dflt, "$.encryptedKey"));
        assertThat(wrapped.header()).isEqualTo(new JweHeader("A256KW", "A256GCM", kek, "caas-dek"));
        assertThat(wrapped.ciphertextBytes()).hasSize(32);
        var small = fixtures.post("/api/v1/crypto/datakey", app.apiKey(), json("{'keyAlias':'%s','keyBits':128}".formatted(kek)));
        assertThat(Base64.getDecoder().decode(read(small, "$.plaintextKey"))).hasSize(16);
        fixtures.post("/api/v1/crypto/datakey", app.apiKey(), json("{'keyAlias':'%s','keyBits':192}".formatted(kek)))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_REQUEST"));
    }

    @Test
    void decryptAndRewrapReturnTheSameDataKey() throws Exception {
        var app = fixtures.registerApp();
        String kek = fixtures.createKey(app.id(), "AES256-KW", "PROD", 2);
        var made = fixtures.post("/api/v1/crypto/datakey", app.apiKey(), json("{'keyAlias':'%s'}".formatted(kek)));
        String plain = read(made, "$.plaintextKey"), wrapped = read(made, "$.encryptedKey");
        fixtures.post("/api/v1/crypto/datakey/decrypt", app.apiKey(), json("{'encryptedKey':'%s'}".formatted(wrapped)))
                .andExpect(jsonPath("$.plaintextKey").value(plain));
        String next = fixtures.rotate(kek);
        String rewrapped = read(fixtures.post("/api/v1/crypto/datakey/rewrap", app.apiKey(),
                json("{'encryptedKey':'%s'}".formatted(wrapped))).andExpect(jsonPath("$.keyAlias").value(next)), "$.encryptedKey");
        fixtures.post("/api/v1/crypto/datakey/decrypt", app.apiKey(), json("{'encryptedKey':'%s'}".formatted(rewrapped)))
                .andExpect(jsonPath("$.plaintextKey").value(plain));
        fixtures.post("/api/v1/crypto/datakey/decrypt", app.apiKey(),
                        json("{'encryptedKey':'%s'}".formatted(ApiFixtures.tamper(wrapped))))
                .andExpect(jsonPath("$.code").value("DECRYPTION_FAILED"));
    }

    @Test
    void ciphertextTokenIsRefusedByDataKeyDecrypt() throws Exception {
        var app = fixtures.registerApp();
        String token = fixtures.encrypt(app, fixtures.createKey(app.id(), "JWE-A256KW", "DEV", 1), "aGVsbG8=");
        fixtures.post("/api/v1/crypto/datakey/decrypt", app.apiKey(), json("{'encryptedKey':'%s'}".formatted(token)))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_REQUEST"));
    }

    @Test
    void hashesKnownVectors() throws Exception {
        var app = fixtures.registerApp();
        Map<String, String> cases = Map.of(
                "{'algorithm':'SHA-256','data':'YWJj'}", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                "{'algorithm':'SHA-256','data':''}", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "{'algorithm':'BLAKE3-256','data':''}", "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262");
        for (var c : cases.entrySet()) {
            fixtures.post("/api/v1/crypto/hash", app.apiKey(), json(c.getKey())).andExpect(jsonPath("$.digest").value(c.getValue()));
        }
        fixtures.post("/api/v1/crypto/hash", app.apiKey(), json("{'algorithm':'MD5','data':''}"))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_REQUEST"));
    }
}
```

- [ ] **Step 2: Run it to see it fail.** Run `mvn -B -pl caas-server -am test -Dtest=SignDataKeyHashApiTest -Dsurefire.failIfNoSpecifiedTests=false`. Expected: compilation failure.
- [ ] **Step 3: Implement the methods, records and endpoints listed in Interfaces.**
- [ ] **Step 4: Run all the module's tests:** `mvn -B -pl caas-server -am verify`. Expected: `BUILD SUCCESS`.
- [ ] **Step 5: Commit:** `git add caas-server && git commit -m "feat(caas-server): sign/verify, data keys and hashing" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"`

---

### Task 11: OpenAPI groups, API-key scheme and examples

**Files:**
- Create: `caas-server/src/main/java/com/org/learning/caas/server/config/OpenApiConfig.java`
- Modify: `api/admin/AdminDtos.java`, `api/crypto/CryptoDtos.java` (`@Schema` examples), and all five controllers (`@Tag`, `@SecurityRequirement(name = "apiKey")`, `@Parameter(hidden = true)` on the caller attribute)
- Test: `api/OpenApiTest.java`

**Interfaces:**
- Produces:
  - two groups:
    - `GroupedOpenApi` "crypto" matching `/api/v1/crypto/**` and `/api/v1/keys/**`;
    - "admin" matching `/api/v1/admin/**`;
  - `@SecurityScheme(name = "apiKey", type = APIKEY, in = HEADER, paramName = "X-API-Key")`;
  - base64 examples: `"aGVsbG8="` for `plaintext`, `message` and `data`; `"Y3R4"` for `aad`.

- [ ] **Step 1: Write the failing test**

```java
class OpenApiTest extends IntegrationTest {
    @Test
    void cryptoGroupDocumentsTheServiceEndpoints() throws Exception {
        mvc.perform(get("/v3/api-docs/crypto")).andExpect(status().isOk())
                .andExpect(jsonPath("$.paths['/api/v1/crypto/encrypt']").exists())
                .andExpect(jsonPath("$.paths['/api/v1/crypto/datakey/rewrap']").exists())
                .andExpect(jsonPath("$.paths['/api/v1/keys']").exists())
                .andExpect(jsonPath("$.paths['/api/v1/admin/apps']").doesNotExist())
                .andExpect(jsonPath("$.components.securitySchemes.apiKey.name").value("X-API-Key"))
                .andExpect(jsonPath("$.components.securitySchemes.apiKey.in").value("header"))
                .andExpect(jsonPath("$.components.schemas.EncryptRequest.properties.plaintext.example").value("aGVsbG8="))
                .andExpect(content().string(not(containsString("caas.caller"))));
    }

    @Test
    void adminGroupDocumentsTheConsoleEndpoints() throws Exception {
        mvc.perform(get("/v3/api-docs/admin"))
                .andExpect(jsonPath("$.paths['/api/v1/admin/keys/{alias}/rotate']").exists())
                .andExpect(jsonPath("$.paths['/api/v1/crypto/encrypt']").doesNotExist());
    }

    @Test
    void swaggerUiNeedsNoKey() throws Exception {
        mvc.perform(get("/swagger-ui/index.html")).andExpect(status().isOk());
    }
}
```

- [ ] **Step 2: Run it to see it fail.** Run `mvn -B -pl caas-server -am test -Dtest=OpenApiTest -Dsurefire.failIfNoSpecifiedTests=false`. Expected: failures, because there are no groups yet (404 on `/v3/api-docs/crypto`).
- [ ] **Step 3: Implement `OpenApiConfig`** and the annotations listed in Files.
- [ ] **Step 4: Run all the module's tests:** `mvn -B -pl caas-server -am verify`. Expected: `BUILD SUCCESS`.
- [ ] **Step 5: Commit:** `git add caas-server && git commit -m "feat(caas-server): Swagger UI with crypto and admin groups" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"`

---

### Task 12: caas-console skeleton and its server client

**Files:**
- Modify: `pom.xml` (add `<module>caas-console</module>`)
- Create: `caas-console/pom.xml`
- Create in `caas-console/src/main/java/com/org/learning/caas/console/`:
  - `CaasConsoleApplication.java`
  - `config/ConsoleProperties.java`, `config/ClientConfig.java`
  - `client/CaasServerClient.java`, `client/RestCaasServerClient.java`, `client/CaasServerException.java`, `client/CaasServerUnavailableException.java`
  - `client/model/AppSummary.java`, `client/model/KeyCounts.java`, `client/model/RegisteredApp.java`, `client/model/KeyView.java`
- Create: `caas-console/src/main/resources/application.yaml`, `application-dev.yaml`
- Test: `client/RestCaasServerClientTest.java`, `config/ConsolePropertiesTest.java`

**Interfaces:**
- Produces:
  - `@ConfigurationProperties("caas.console") @Validated record ConsoleProperties(@NotBlank String serverBaseUrl, @NotBlank String adminApiKey)`.
  - Model records, each `@JsonIgnoreProperties(ignoreUnknown = true)`:
    - `AppSummary(UUID id, String name, String owner, String description, String apiKeyPrefix, KeyCounts keyCounts, Instant createdAt)`;
    - `KeyCounts(int active, int grace, int expired, int disabled, int rotationDue)`;
    - `RegisteredApp(UUID id, String name, String owner, String description, String apiKey, String apiKeyPrefix, Instant createdAt)`;
    - `KeyView(...)`, with exactly the server's `KeyView` fields (Task 8).
  - `interface CaasServerClient`:
    - `List<AppSummary> listApplications()`;
    - `AppSummary getApplication(UUID id)`;
    - `RegisteredApp registerApplication(String name, String owner, String description)`;
    - `List<KeyView> listKeys(UUID appId, String environment, String status, String profile)`. Query parameters go in the order environment, status, profile, and blank or null filters are left out;
    - `KeyView getKey(String alias)`;
    - `KeyView createKey(UUID appId, String profile, String environment, int validityYears, String description)`;
    - `KeyView rotateKey(String alias, int validityYears)`;
    - `KeyView disableKey(String alias)` and `KeyView enableKey(String alias)`.
  - `RestCaasServerClient(RestClient restClient)` implements it against the admin endpoints:
    - a 4xx or 5xx response becomes `CaasServerException(int status, String code, String detail)`, with accessors `status()`, `code()` and `detail()`, and `code` and `detail` read from the problem JSON;
    - a `ResourceAccessException` becomes `CaasServerUnavailableException(String message, Throwable cause)`.
  - `ClientConfig`:
    - `RestClient caasRestClient(RestClient.Builder builder, ConsoleProperties p)`, with base URL `p.serverBaseUrl()` and default header `X-API-Key: p.adminApiKey()`;
    - `CaasServerClient caasServerClient(RestClient caasRestClient)`;
    - `Clock clock()`, returning `Clock.systemDefaultZone()`.

pom:
- the BOM imports from Global Constraints;
- `spring-boot-starter-webmvc`, `spring-boot-starter-thymeleaf`, `spring-boot-starter-validation`, `spring-boot-starter-restclient`;
- tests: `spring-boot-starter-test`, `spring-boot-starter-webmvc-test`;
- `spring-boot-maven-plugin` with `repackage`, and `<finalName>caas-console</finalName>`;
- no dependency on `crypto-core`.

`application.yaml`:
- `server.port: 8081`, `server.address: 127.0.0.1`;
- `caas.console.server-base-url: ${CAAS_SERVER_URL:http://localhost:8080}`;
- `caas.console.admin-api-key: ${CAAS_ADMIN_API_KEY:}`.

`application-dev.yaml`: `caas.console.admin-api-key: dev-admin-key`.

- [ ] **Step 1: Write the failing tests**

```java
class RestCaasServerClientTest {
    static final UUID APP = UUID.fromString("3f2b6c1e-0000-4000-8000-000000000001");
    RestClient.Builder builder = RestClient.builder().baseUrl("http://caas.test").defaultHeader("X-API-Key", "admin-key");
    MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
    RestCaasServerClient client = new RestCaasServerClient(builder.build());

    @Test
    void listsKeysWithFiltersAndTheAdminKey() {
        server.expect(requestTo("http://caas.test/api/v1/admin/apps/" + APP + "/keys?environment=PROD&status=GRACE"))
                .andExpect(header("X-API-Key", "admin-key"))
                .andRespond(withSuccess("""
                        [{"alias":"20250115093011422","applicationId":"%s","profile":"JWE-A256KW","format":"AES 256",
                          "usage":["ENCRYPT","DECRYPT"],"status":"GRACE","rotationDue":false,"environment":"PROD",
                          "description":null,"effectiveAt":"2025-01-15T09:30:11.422Z","expiresAt":"2027-01-15T09:30:11.422Z",
                          "validityYears":2,"rotatedFrom":null,"rotatedTo":"20261209171050847",
                          "rotatedAt":"2026-12-09T17:10:50.847Z","createdAt":"2025-01-15T09:30:11.422Z",
                          "updatedAt":"2026-12-09T17:10:50.847Z","unknownField":1}]""".formatted(APP), MediaType.APPLICATION_JSON));
        assertThat(client.listKeys(APP, "PROD", "GRACE", " ")).singleElement().satisfies(k -> {
            assertThat(k.rotatedTo()).isEqualTo("20261209171050847");
            assertThat(k.expiresAt()).isEqualTo(Instant.parse("2027-01-15T09:30:11.422Z"));
        });
        server.verify();
    }

    @Test
    void registerPostsJson() {
        server.expect(requestTo("http://caas.test/api/v1/admin/apps")).andExpect(method(HttpMethod.POST))
                .andExpect(jsonPath("$.name").value("orders-service")).andExpect(jsonPath("$.owner").value("team-orders"))
                .andRespond(withStatus(HttpStatus.CREATED).contentType(MediaType.APPLICATION_JSON).body("""
                        {"id":"%s","name":"orders-service","owner":"team-orders","description":null,
                         "apiKey":"caas_k","apiKeyPrefix":"caas_k","createdAt":"2026-12-09T12:00:00Z"}""".formatted(APP)));
        assertThat(client.registerApplication("orders-service", "team-orders", null).apiKey()).isEqualTo("caas_k");
    }

    @Test
    void problemResponsesBecomeCaasServerExceptions() {
        server.expect(requestTo("http://caas.test/api/v1/admin/keys/20261209171050847/rotate"))
                .andRespond(withStatus(HttpStatus.CONFLICT).contentType(MediaType.APPLICATION_PROBLEM_JSON)
                        .body("{\"code\":\"KEY_EXPIRED\",\"detail\":\"key 20261209171050847 expired\"}"));
        assertThatThrownBy(() -> client.rotateKey("20261209171050847", 2)).isInstanceOfSatisfying(CaasServerException.class, e -> {
            assertThat(e.status()).isEqualTo(409);
            assertThat(e.code()).isEqualTo("KEY_EXPIRED");
            assertThat(e.detail()).isEqualTo("key 20261209171050847 expired");
        });
    }

    @Test
    void connectionFailureBecomesUnavailable() {
        server.expect(requestTo("http://caas.test/api/v1/admin/apps")).andRespond(request -> {
            throw new ConnectException("refused");
        });
        assertThatThrownBy(client::listApplications).isInstanceOf(CaasServerUnavailableException.class);
    }
}

class ConsolePropertiesTest {
    private final ApplicationContextRunner runner = new ApplicationContextRunner().withUserConfiguration(Bind.class)
            .withPropertyValues("caas.console.server-base-url=http://localhost:8080");

    @EnableConfigurationProperties(ConsoleProperties.class)
    static class Bind {
    }

    @Test void startupFailsWithoutAdminKey() { runner.run(ctx -> assertThat(ctx).hasFailed()); }
}
```

- [ ] **Step 2: Run them to see them fail.** Run `mvn -B -pl caas-console test`. Expected: compilation failure.
- [ ] **Step 3: Implement everything in the Files list,** as specified in Interfaces. `CaasConsoleApplication` is annotated `@SpringBootApplication @ConfigurationPropertiesScan` and declares no beans.
- [ ] **Step 4: Run them to see them pass:** `mvn -B -pl caas-console verify`. Expected: `BUILD SUCCESS`.
- [ ] **Step 5: Commit:** `git add pom.xml caas-console && git commit -m "feat(caas-console): skeleton and REST client for the admin API" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"`

---

### Task 13: Console: applications, registration and the Details tab

**Files:**
- Create in `caas-console/src/main/java/com/org/learning/caas/console/web/`: `ApplicationsController.java`, `ConsoleErrorAdvice.java`, `DateFormats.java`, `RegisterAppForm.java`
- Create in `caas-console/src/main/resources/`: `templates/layout.html`, `apps.html`, `app-new.html`, `app-created.html`, `app-details.html`, `unavailable.html`, `problem.html`; `static/css/caas.css`; `static/js/copy.js`
- Create (test): `support/FakeCaasServerClient.java`, `support/ConsoleTestConfig.java`, `support/ConsolePageTest.java`
- Test: `web/ApplicationsPagesTest.java`

**Interfaces:**
- Consumes: `CaasServerClient`, the model records and the exceptions (Task 12).
- Produces:
  - `@Component("dates") DateFormats(Clock clock)`:
    - `String day(Instant i)` formats `dd MMM yyyy` in English and upper case, in `clock.getZone()`, and gives `"—"` for null;
    - `long daysUntil(Instant i)` returns `ChronoUnit.DAYS.between(clock.instant(), i)`.
  - `record RegisterAppForm(@NotBlank(message = "Name is required") String name, @NotBlank(message = "Owner is required") String owner, String description)`. Blank optional fields reach the client as `null`.
  - Routes:
    - `GET /` → view `apps`;
    - `GET /apps/new` → `app-new`;
    - `POST /apps`: on success, flash attribute `registered` and redirect to `/apps/{id}/created`; on a validation error or a `CaasServerException`, re-render `app-new` with the message;
    - `GET /apps/{id}/created` → `app-created` while the flash exists, otherwise a redirect to `/apps/{id}/details`;
    - `GET /apps/{id}` → redirect to `/apps/{id}/details`;
    - `GET /apps/{id}/details` → `app-details`.
  - `@ControllerAdvice ConsoleErrorAdvice`:
    - `CaasServerUnavailableException` → status 503 and view `unavailable`, with the text "CaaS server is unreachable";
    - `CaasServerException` on a page → view `problem`, with the server's status and detail.
  - Layout:
    - an app header;
    - tabs **Details** and **Key inventory** as links, the active one underlined in `--accent`;
    - a pill-shaped primary button;
    - accent-coloured links.

    `caas.css` defines `--accent: #2457d6`, so the colours are generic. There are no external CDNs. `copy.js` copies `[data-copy]` targets with `navigator.clipboard`.
  - The Details tab shows:
    - name, owner, description, and the created date via `${@dates.day(...)}`;
    - the API key prefix followed by `…`;
    - counts labelled Active, Grace, Expired, Disabled and Rotation due;
    - a link to `<serverBaseUrl>/swagger-ui.html`;
    - a `curl` example posting `{"keyAlias":"<alias>","plaintext":"aGVsbG8="}` to `<serverBaseUrl>/api/v1/crypto/encrypt` with `X-API-Key`.
  - Test support:
    - `FakeCaasServerClient implements CaasServerClient`:
      - public `Map<UUID, AppSummary> apps`, `Map<String, KeyView> keys`, `List<String> calls`;
      - each call is recorded as `name|arg|arg...` using `String.valueOf`;
      - `RuntimeException failNext` is thrown once, then cleared;
      - `boolean unavailable` makes every call throw `CaasServerUnavailableException`;
      - `reset()` re-seeds `PAYMENTS`, `ACTIVE_KEY`, `GRACE_KEY` and `DUE_KEY`;
      - `NEW_API_KEY` is `"caas_" + "K".repeat(43)`;
      - `createKey` returns alias `20261209120000001`, and `rotateKey` returns alias `20261209120000002`, expiring after the requested years.
    - `ConsoleTestConfig` is a `@TestConfiguration` declaring `@Bean @Primary FakeCaasServerClient` and `@Bean @Primary Clock`, fixed at `2026-12-09T12:00:00Z` UTC.
    - `ConsolePageTest`:
      - annotated `@SpringBootTest(properties = {"caas.console.server-base-url=http://caas.test", "caas.console.admin-api-key=console-admin-secret"}) @AutoConfigureMockMvc @Import(ConsoleTestConfig.class)`;
      - fields `MockMvc mvc` and `FakeCaasServerClient caas`;
      - `@BeforeEach caas.reset()`.
  - Seed data, with `APP_ID = 3f2b6c1e-0000-4000-8000-000000000001`:
    - `PAYMENTS` = `payments-service`, owner `team-payments`, prefix `caas_Ab3dE9x`, counts `(2, 1, 0, 0, 1)`, created `2026-12-09T09:00:00Z`.
    - `ACTIVE_KEY`:
      - alias `20261209171050847`, `JWE-A256KW` / `AES 256` / `[ENCRYPT, DECRYPT]`, ACTIVE, PROD;
      - effective `2026-12-09T17:10:50.847Z`, expires `2028-12-09T17:10:50.847Z`, validity 2;
      - rotatedFrom `20250115093011422`.
    - `GRACE_KEY`:
      - alias `20250115093011422`, JWE-A256KW, GRACE, PROD;
      - effective `2025-01-15T09:30:11.422Z`, expires `2027-01-15T09:30:11.422Z`;
      - rotatedTo `20261209171050847`.
    - `DUE_KEY`:
      - alias `20260301080000000`, `HMAC-SHA256` / `HMAC 256` / `[SIGN, VERIFY]`, ACTIVE, `rotationDue` true, SIT;
      - expires `2027-03-01T08:00:00Z`, validity 1.

- [ ] **Step 1: Write the failing test**

```java
class ApplicationsPagesTest extends ConsolePageTest {
    static final String APP = FakeCaasServerClient.APP_ID.toString();

    @Test
    void homeListsApplications() throws Exception {
        mvc.perform(get("/")).andExpect(status().isOk()).andExpect(content().string(allOf(
                containsString("payments-service"), containsString("team-payments"), containsString("Register application"))));
    }

    @Test
    void registeringShowsTheApiKeyExactlyOnce() throws Exception {
        MvcResult posted = mvc.perform(post("/apps").param("name", "orders-service").param("owner", "team-orders").param("description", ""))
                .andExpect(status().is3xxRedirection()).andReturn();
        String created = posted.getResponse().getRedirectedUrl();
        assertThat(created).matches("/apps/[0-9a-f-]{36}/created");
        mvc.perform(get(created).flashAttrs(posted.getFlashMap())).andExpect(content().string(allOf(
                containsString(FakeCaasServerClient.NEW_API_KEY), containsString("You can't see this key again"))));
        mvc.perform(get(created)).andExpect(redirectedUrlPattern("/apps/*/details"));
        assertThat(caas.calls).contains("registerApplication|orders-service|team-orders|null");
    }

    @Test
    void missingNameReRendersForm() throws Exception {
        mvc.perform(post("/apps").param("name", "").param("owner", "team"))
                .andExpect(status().isOk()).andExpect(content().string(containsString("Name is required")));
        assertThat(caas.calls).isEmpty();
    }

    @Test
    void serverRejectionShowsItsMessageOnTheForm() throws Exception {
        caas.failNext = new CaasServerException(409, "CONFLICT", "an application named orders-service already exists");
        mvc.perform(post("/apps").param("name", "orders-service").param("owner", "team"))
                .andExpect(status().isOk()).andExpect(content().string(containsString("already exists")));
    }

    @Test
    void detailsTabShowsTheApplication() throws Exception {
        mvc.perform(get("/apps/" + APP + "/details")).andExpect(status().isOk()).andExpect(content().string(allOf(
                containsString("payments-service"), containsString("team-payments"), containsString("caas_Ab3dE9x…"),
                containsString("09 DEC 2026"), containsString("Rotation due"),
                containsString("http://caas.test/swagger-ui.html"), containsString("http://caas.test/api/v1/crypto/encrypt"),
                containsString("href=\"/apps/" + APP + "/keys\""), not(containsString("console-admin-secret")))));
        mvc.perform(get("/apps/" + APP)).andExpect(redirectedUrl("/apps/" + APP + "/details"));
    }

    @Test
    void serverDownShowsBanner() throws Exception {
        caas.unavailable = true;
        mvc.perform(get("/")).andExpect(status().isServiceUnavailable())
                .andExpect(content().string(containsString("CaaS server is unreachable")));
    }
}
```

- [ ] **Step 2: Run it to see it fail.** Run `mvn -B -pl caas-console test -Dtest=ApplicationsPagesTest -Dsurefire.failIfNoSpecifiedTests=false`. Expected: compilation failure.
- [ ] **Step 3: Implement the controller, advice, helper, form, templates, CSS and JS** listed in Files.
- [ ] **Step 4: Run all the module's tests:** `mvn -B -pl caas-console verify`. Expected: `BUILD SUCCESS`.
- [ ] **Step 5: Commit:** `git add caas-console && git commit -m "feat(caas-console): applications, registration and Details tab" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"`

---

### Task 14: Console: Key inventory, Request new key, key detail, rotate, disable and enable

**Files:**
- Create in `caas-console/src/main/java/com/org/learning/caas/console/web/`: `KeyInventoryController.java`, `KeyDetailController.java`, `NewKeyForm.java`
- Create in `caas-console/src/main/resources/templates/`: `app-keys.html`, `key-new.html`, `key-detail.html`, `key-rotate.html`
- Test: `web/KeyPagesTest.java`

**Interfaces:**
- Consumes: Task 12's client, and Task 13's `DateFormats`, layout, `FakeCaasServerClient` and `ConsolePageTest`.
- Produces:
  - `record NewKeyForm(@NotBlank(message = "Choose a profile") String profile, @NotBlank(message = "Choose an environment") String environment, @NotNull Integer validityYears, String description)`.
  - Routes:
    - `GET /apps/{id}/keys?environment=&status=&profile=` → `app-keys`;
    - `GET /apps/{id}/keys/new` → `key-new`;
    - `POST /apps/{id}/keys`: on success, flash `message` "Key <alias> created" and redirect to `/apps/{id}/keys`; on a validation or server error, re-render `key-new`;
    - `GET /apps/{id}/keys/{alias}` → `key-detail`;
    - `GET /apps/{id}/keys/{alias}/rotate` → `key-rotate`;
    - `POST /apps/{id}/keys/{alias}/rotate` → flash `message` "Rotated. New alias <new> is Active; <old> decrypts only until <dd MMM yyyy>.", then a redirect to `/apps/{id}/keys/{new}`;
    - `POST /apps/{id}/keys/{alias}/disable` and `/enable` → flash and redirect to the detail page;
    - a `CaasServerException` on any POST becomes flash `error` with its detail, and a redirect back.
  - Inventory table, in this column order: Key alias (link), Key format, Status, Key usage, Key profile, Effective date, Expiry date, Environment, Updated at. Badges: "Rotation due", and "Grace → <rotatedTo>". There are **Filters** (environment DEV/SIT/UAT/PROD, status ACTIVE/GRACE/EXPIRED/DISABLED, profile) and a **Request new key** link.
  - The new-key form offers exactly the six profile codes, the four environments, and validity 1 or 2 years.
  - Key detail:
    - every field, the rotation chain as links, and "<n> days" until expiry;
    - **Rotate key** only for ACTIVE keys;
    - **Disable** for keys that aren't disabled, and **Enable** for disabled ones.
  - The rotate page reads: "A new alias becomes Active. This alias decrypts only until <expiry>. Re-encrypt data before then." It has a validity select, defaulting to the key's `validityYears`.

- [ ] **Step 1: Write the failing test**

```java
class KeyPagesTest extends ConsolePageTest {
    static final String APP = FakeCaasServerClient.APP_ID.toString();
    static final String KEYS = "/apps/" + APP + "/keys";

    @Test
    void inventoryShowsColumnsRowsAndBadges() throws Exception {
        mvc.perform(get(KEYS)).andExpect(status().isOk()).andExpect(content().string(allOf(
                containsString("Key inventory"), containsString("Request new key"), containsString("Key alias"),
                containsString("Key format"), containsString("Key usage"), containsString("Key profile"),
                containsString("Effective date"), containsString("Expiry date"), containsString("Environment"),
                containsString("Updated at"), containsString("20261209171050847"), containsString("AES 256"),
                containsString("Encrypt, Decrypt"), containsString("09 DEC 2026"), containsString("09 DEC 2028"),
                containsString("Grace → 20261209171050847"), containsString("Rotation due"))));
    }

    @Test
    void filtersReachTheServer() throws Exception {
        mvc.perform(get(KEYS).param("environment", "PROD").param("status", "GRACE")).andExpect(status().isOk());
        assertThat(caas.calls).contains("listKeys|" + APP + "|PROD|GRACE|null");
    }

    @Test
    void newKeyFormOffersOnlyTheSpecChoices() throws Exception {
        mvc.perform(get(KEYS + "/new")).andExpect(content().string(allOf(
                containsString("JWE-A128KW"), containsString("JWE-A256KW"), not(containsString("CHACHA20")),
                containsString("HMAC-SHA256"), containsString("HMAC-SHA384"), containsString("HMAC-SHA512"),
                containsString("AES256-KW"), containsString("SIT"), containsString("UAT"), not(containsString("ECB")))));
    }

    @Test
    void requestNewKeyCreatesAndRedirects() throws Exception {
        mvc.perform(post(KEYS).param("profile", "HMAC-SHA256").param("environment", "SIT").param("validityYears", "1")
                        .param("description", "webhooks"))
                .andExpect(redirectedUrl(KEYS)).andExpect(flash().attribute("message", containsString("created")));
        assertThat(caas.calls).contains("createKey|" + APP + "|HMAC-SHA256|SIT|1|webhooks");
    }

    @Test
    void missingProfileReRendersForm() throws Exception {
        mvc.perform(post(KEYS).param("environment", "SIT").param("validityYears", "1"))
                .andExpect(status().isOk()).andExpect(content().string(containsString("Choose a profile")));
        assertThat(caas.calls).noneMatch(c -> c.startsWith("createKey"));
    }

    @Test
    void keyDetailShowsChainDaysAndActions() throws Exception {
        mvc.perform(get(KEYS + "/20250115093011422")).andExpect(content().string(allOf(
                containsString("GRACE"), containsString("href=\"" + KEYS + "/20261209171050847\""),
                containsString("36 days"), containsString("Disable"), not(containsString("Rotate key")))));
    }

    @Test
    void rotateConfirmationSpellsOutTheConsequence() throws Exception {
        mvc.perform(get(KEYS + "/20261209171050847/rotate")).andExpect(content().string(allOf(
                containsString("A new alias becomes Active"), containsString("decrypts only until 09 DEC 2028"),
                containsString("Re-encrypt"))));
    }

    @Test
    void rotatingRedirectsToTheNewKey() throws Exception {
        mvc.perform(post(KEYS + "/20261209171050847/rotate").param("validityYears", "2"))
                .andExpect(redirectedUrl(KEYS + "/20261209120000002"))
                .andExpect(flash().attribute("message", containsString("09 DEC 2028")));
        assertThat(caas.calls).contains("rotateKey|20261209171050847|2");
    }

    @Test
    void disableAndEnable() throws Exception {
        mvc.perform(post(KEYS + "/20261209171050847/disable")).andExpect(redirectedUrl(KEYS + "/20261209171050847"));
        mvc.perform(post(KEYS + "/20261209171050847/enable")).andExpect(redirectedUrl(KEYS + "/20261209171050847"));
        assertThat(caas.calls).contains("disableKey|20261209171050847", "enableKey|20261209171050847");
    }

    @Test
    void serverRefusalBecomesAFlashError() throws Exception {
        caas.failNext = new CaasServerException(409, "KEY_EXPIRED", "key 20261209171050847 expired");
        mvc.perform(post(KEYS + "/20261209171050847/rotate").param("validityYears", "2"))
                .andExpect(redirectedUrl(KEYS + "/20261209171050847"))
                .andExpect(flash().attribute("error", containsString("expired")));
    }
}
```

- [ ] **Step 2: Run it to see it fail.** Run `mvn -B -pl caas-console test -Dtest=KeyPagesTest -Dsurefire.failIfNoSpecifiedTests=false`. Expected: compilation failure.
- [ ] **Step 3: Implement the controllers, form and templates** listed in Files.
- [ ] **Step 4: Run all the module's tests:** `mvn -B -pl caas-console verify`. Expected: `BUILD SUCCESS`.
- [ ] **Step 5: Commit:** `git add caas-console && git commit -m "feat(caas-console): key inventory, key detail and rotation" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"`

---

### Task 15: README section and an end-to-end smoke run

**Files:**
- Modify: `README.md`:
  - new §14 "Crypto-as-a-Service (CaaS)";
  - References becomes §15;
  - update the table of contents and the §13 Project structure tree.
- Create: `images/icons/heading/README/14-crypto-as-a-service.svg`. Copy the pattern of `10-keys-and-keystores.svg`: a 40 px rounded rectangle with white text.
- Rename: `images/icons/heading/README/14-references.svg` → `15-references.svg`, fixing every reference: `grep -n '14-references' README.md`.

**Interfaces:**
- Consumes: everything built so far.

The new §14 covers:
- what CaaS is, and why services don't hold keys;
- a Mermaid flowchart: services and the console call caas-server, which uses Postgres and the master-key file;
- the API table from spec §5.5;
- the token formats from spec §5.4: a JWE from the smoke run with its decoded view, the decrypt check order, why Key Wrap plus a fresh CEK per token, the detached JWS for signatures, and rotation through `kid` (an old alias keeps decrypting until its own expiry);
- rotation and grace, with the status matrix from spec §5.3 and the warning that data must be re-encrypted before the old key's expiry;
- the warning that losing `~/.caas/master-key.p12` loses every key;
- how to run it, using the commands from Step 2.

- [ ] **Step 1: Write the README section and the icon,** and renumber References.
- [ ] **Step 2: Run the stack**

```bash
docker compose up -d
mvn -q -DskipTests package
java -jar caas-server/target/caas-server.jar --spring.profiles.active=dev &
java -jar caas-console/target/caas-console.jar --spring.profiles.active=dev &
```

Expected: both logs show `Started Caas…Application`.
- [ ] **Step 3: Walk the success story with curl.** It needs `jq`.

```bash
A='-H X-API-Key:dev-admin-key -H Content-Type:application/json'
APP=$(curl -s $A -d '{"name":"smoke","owner":"me"}' localhost:8080/api/v1/admin/apps)
KEY=$(echo "$APP" | jq -r .apiKey); ID=$(echo "$APP" | jq -r .id)
ALIAS=$(curl -s $A -d '{"profile":"JWE-A256KW","environment":"DEV","validityYears":1}' localhost:8080/api/v1/admin/apps/$ID/keys | jq -r .alias)
TOKEN=$(curl -s -H "X-API-Key: $KEY" -H Content-Type:application/json -d "{\"keyAlias\":\"$ALIAS\",\"plaintext\":\"aGVsbG8=\"}" localhost:8080/api/v1/crypto/encrypt | jq -r .ciphertext)
curl -s -H "X-API-Key: $KEY" -H Content-Type:application/json -d "{\"ciphertext\":\"$TOKEN\"}" localhost:8080/api/v1/crypto/decrypt | jq -r .plaintext
curl -s localhost:8081/ | grep -c smoke
curl -s -o /dev/null -w '%{http_code}\n' localhost:8080/swagger-ui/index.html
```

Expected: `aGVsbG8=`, then `1` or more, then `200`.
- [ ] **Step 4: Check the console by eye.** Open `http://localhost:8081`, then go to app **smoke**, then **Key inventory**, then the alias, then **Rotate key**, then confirm. Expected: the new alias is Active, and the old row shows "Grace → <new>". Stop both apps afterwards with `kill %1 %2`.
- [ ] **Step 5: Run the full build.** Run `mvn -B verify`. Expected: `BUILD SUCCESS` for `learning-crypto`, `crypto-core`, `caas-server` and `caas-console`. CI runs the same command; GitHub's `ubuntu-latest` provides Docker for Testcontainers.
- [ ] **Step 6: Commit:** `git add README.md images && git commit -m "docs: README section for crypto-as-a-service" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"`
