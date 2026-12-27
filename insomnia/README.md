# Insomnia collection

[`caas-api.yaml`](caas-api.yaml) is an [Insomnia](https://insomnia.rest) collection for the CaaS REST API. It covers caas-server's 22 endpoints, its OpenAPI document and four Vault calls. It has an environment for each of DEV, SIT, UAT and PROD, and it carries every secret the requests need on the local dev stack. Every request works on its own: there's nothing to run first. Insomnia 13 reads it (format `collection.insomnia.rest/5.0`, as of 2026).

## How do I use it?

1. Start Vault, PostgreSQL and caas-server with the `dev` profile, as [caas-server/README.md](../caas-server/README.md#how-do-i-start-it) shows.
2. In Insomnia, **Import** → **From File** → `insomnia/caas-api.yaml`. If an older import of this collection is still there, delete it first.
3. Pick an environment: **DEV**, **SIT**, **UAT** or **PROD**.
4. Send any request. **Run Collection** sends them all in order. Each request has tests: its status code, plus checks such as "Decrypt returns what Encrypt got" and "Verify says valid".

## How can every request work on its own?

- **All requests sit in one folder, `CaaS`, whose scripts do the work.** Before a request goes out, the folder's pre-request script finds the saved values the request uses (`{{ _.name }}` in its URL, headers or body). It then makes each one the active environment doesn't have yet.
- **It makes them in dependency order.** First the application, which gives `app_id` and `app_api_key`. Then the key a request needs: `enc_key_alias`, `sig_key_alias` or `wrap_key_alias`. Then a `ciphertext`, a `signature` or an `encrypted_key` if the request takes one, and `vault_token` for Vault. Sending **Decrypt** first, for example, registers an application, creates an encryption key, encrypts the sample plaintext, then decrypts it.
- **Each value is made once per environment, then reused.** The scripts save it in the active environment, where you can see it. Requests that return a new value save it too: **Rotate encryption key** saves the successor's alias, and **Re-encrypt** saves the new ciphertext.
- **Saved values that stopped working are cleared.** After a database or Vault reset, the server rejects them: a 401 for the API key, `APPLICATION_NOT_FOUND` or `KEY_NOT_FOUND` for the application or a key, a 403 from Vault for the token. The folder's after-response script then clears them and fails a test named "Saved values still valid". Send again, and new ones are made.

## Which secrets does it hold?

<img src="images/tables/README/which-secrets-does-it-hold.webp" width="700" alt="Table: Which secrets does it hold? (admin_api_key, demo_api_key, vault_username, vault_password, app_api_key, vault_token)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: Which secrets does it hold? -->
| Variable | Value | What it is |
|---|---|---|
| `admin_api_key` | `dev-admin-key` | The admin API key, for the `/api/v1/admin` calls. `vault/init.sh` puts it in Vault at `secret/caas/server`, and caas-server reads it from there |
| `demo_api_key` | `caas_dev-demo-key` | The API key of `trading-partner`, the demo application the `dev` profile creates |
| `vault_username`, `vault_password` | `admin`, `admin` | The Vault UI login that `vault/init.sh` creates |
| `app_api_key` | Saved the first time a request needs it | The environment's own application's API key. The server shows it only once, at registration |
| `vault_token` | Saved the first time a Vault request needs it | A Vault token with the `caas-admin` policy |

</details>

- **These are the local stack's dev values**, already published in this repository. Never put a real secret in `caas-api.yaml`: it's committed to a public repository. For real secrets, use a **Private environment**: Insomnia neither exports nor syncs those.
- **If you change a value elsewhere**, such as the Vault UI password or the admin key in Vault, change it in the **Base Environment** too. The **Admin API key (KV)** request checks that `admin_api_key` matches Vault.

## How do the environments work?

- **One caas-server holds the keys for every environment.** DEV, SIT, UAT and PROD each set `key_environment`, the environment the keys are created in, which **List the application's keys** filters on. To use a separate server per environment, set `base_url` and `vault_url` in that environment.
- **Each environment has its own application.** Switching environment switches application, keys and saved values. **Register application** gives the active environment a fresh one, and the next requests make its keys.
- **Sample data is base64:** `plaintext`, `aad` and `message` decode to "Hello, CaaS!", "order-42" and "Pay 100 EUR".

## Which requests change state?

- **The first request that needs something creates it:** an application, keys, or a Vault login. After that, only requests that create something add rows: **Register application**, the **Create** requests, **Rotate encryption key**. Each application's name ends in a timestamp, because names are unique.
- **Rotate, Disable and Enable act on the encryption key** (`enc_key_alias`). The old key goes into Grace: it still decrypts, verifies and unwraps until its own expiry, or the earlier `oldKeyExpiresAt` you add to the body. **Re-encrypt** and **Rewrap data key** then move a ciphertext or a data key to the new key, and **Re-sign** does it for a signature.
- **Disable stops the key completely** until **Enable**: Encrypt and Decrypt with it fail in between.

## How do I change it?

- **Keep new requests inside the `CaaS` folder.** Its scripts make the saved values; a request outside it gets none of them.
- **Keep `type: collection.insomnia.rest/5.0` as the very first line.** Insomnia's import screen tries its v5 importer only on a file that starts with `type: `. With a comment above it, the import fails with "No importers found for file".
- **Before you export over this file, empty the saved values** in DEV, SIT, UAT and PROD. Once requests have run, those environments hold live API keys, a Vault token and ciphertexts, and an export writes them all into the file.
