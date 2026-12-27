# caas-console

The CaaS admin console: a Thymeleaf web UI for operators. It registers applications and manages their keys (create, rotate, disable, enable) by calling the admin API of [caas-server](../caas-server/README.md) with the admin key. It holds no key material and needs no database. It listens on 127.0.0.1:8081 only, so other machines can't reach it.

## What does it do?

It opens on an application's Key inventory: the tabs Details and Key inventory, Filters ▾, a Request new key button, and the keys with the newest first.

<img src="images/tables/README/what-does-it-do.webp" width="700" alt="Table: What does it do? (/, /apps/{id}/keys, /apps/{id}/details, /apps/{id}/keys/new, /apps/{id}/keys/{alias}, /apps, /apps/new)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: What does it do? -->
| Page | What it shows |
|---|---|
| `/` | The Key inventory of the application you opened last, otherwise of the newest application. With no applications yet, it asks you to register one |
| `/apps/{id}/keys` | The Key inventory tab: Filters ▾ (environment, status, profile), Request new key, and the keys sorted by Updated at, newest first. `/apps/{id}` opens it too |
| `/apps/{id}/details` | The Details tab |
| `/apps/{id}/keys/new` | A form to request a new key: profile, environment, validity in years and a description |
| `/apps/{id}/keys/{alias}` | One key and its rotation chain, with rotate, disable and enable |
| `/apps` | The applications with their key counts, and Register application |
| `/apps/new` | A form to register an application. The next page shows its API key once, with a copy button |

</details>

On the tab pages, a "Switch application ▾" menu at the right of the tabs lists the other applications, then All applications and Register application. The header links to Key inventory and Applications. The console remembers the last application in a cookie, `caas-app` (HttpOnly, SameSite=Lax, kept for a year).

The console starts even when caas-server is down. Whenever the server can't be reached, or doesn't answer within 10 seconds, the page answers 503 and says "CaaS server is unreachable". After such a timeout, look at the key again before you repeat an action like a rotation: the server may still have carried it out.

The console has no login: it trusts whoever can reach it on 127.0.0.1. To keep web pages in your browser out, it answers 403 in two cases:
- a request addressed to any host but `localhost`, `127.0.0.1` or `[::1]`, which is how a page that points its own domain at 127.0.0.1 (DNS rebinding) reaches it;
- a form posted from another site.

## How do I start it?

1. Start caas-server first, as [its README](../caas-server/README.md#how-do-i-start-it) says.
2. Start the console with the `dev` profile. Its admin key, `dev-admin-key`, is the one the server's `dev` profile expects:
   - **IntelliJ:** in the run configuration of `CaasConsoleApplication`, set **Active profiles** to `dev`, or add the environment variable `SPRING_PROFILES_ACTIVE=dev`.
   - **Command line,** from the repository root:

     ```bash
     mvn -q -pl caas-console -am package -DskipTests
     java -jar caas-console/target/caas-console.jar --spring.profiles.active=dev
     ```

3. Open http://127.0.0.1:8081. On an empty dev database the server creates demo data, so the console opens on the Key inventory of `trading-partner`, which has 9 keys.

Without the `dev` profile, startup stops with "must not be blank" for `caas.console.adminApiKey`. Outside dev, set these:

<img src="images/tables/README/how-do-i-start-it.webp" width="700" alt="Table: How do I start it? (CAAS_ADMIN_API_KEY, CAAS_SERVER_URL)">

<details><summary>Table as text (to search, copy and use the links)</summary>

<!-- title: How do I start it? -->
| Variable | Default | What it is |
|---|---|---|
| `CAAS_ADMIN_API_KEY` | none, required | The server's admin key: the one the server reads from Vault, at `secret/caas/server` |
| `CAAS_SERVER_URL` | `http://localhost:8080` | Where caas-server runs |

</details>

## How do I run the tests?

```bash
mvn -pl caas-console -am verify
```

The tests use a fake server client, so they need neither caas-server nor Docker.
