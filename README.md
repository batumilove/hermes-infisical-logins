# infisical-logins — Infisical as a login source for `browser_vault`

A standalone Hermes Agent plugin that registers an in-process `LoginBackend` through
`ctx.register_login_backend`, so `browser_vault` can list and fill website logins that a team keeps
in one shared Infisical project. Each Hermes host authenticates with its own Machine Identity
(Universal Auth) or a static token, so nothing is ever prompted and `needs_unlock` stays `False`
(headless sessions keep working). The agent sees handles and metadata only; Hermes resolves one
password per fill, server-side, after the page origin matched the item exactly.

**Status: prototype / documentation.** Nothing here talks to a real Infisical instance, no secrets are
stored, and nothing is installed or changed in production. The tests run against a fake API only.
Tested against the Hermes Agent 2026-11 checkout (`agent/vault_backends/*`,
`hermes_cli/plugins_registrars.py`, `website/docs/developer-guide/browser-vault-plugin.md`).

## Infisical layout

Logins live as flat keys in **one folder** (project + environment + `folder`, default `/browser-logins`)
of the shared project, one item name per login. The item name is `[A-Za-z0-9_-]+` and the field is
separated by a dot — Infisical blocks `/` in key names ([Infisical/infisical#5598](https://github.com/Infisical/infisical/issues/5598)):

```
browser-logins/github.username   alice                      identifier (metadata, not a secret)
browser-logins/github.password   ••••••••                  fetched by key once per fill
browser-logins/github.otp        amazon-woot                optional: a key name in the OTP vault -> the current
                                                             code is read from <otp_vault_url>/v1/totp/code/<name>;
                                                             the seed never leaves the vault
browser-logins/github.totp       JBSWY3DPEHPK3PXP           optional fallback (no vault): base32 seed or otpauth:// URI
browser-logins/github.origins    https://github.com,https://gist.github.com   exact origins, comma-separated
```

| Hermes | Infisical / OTP vault |
|---|---|
| handle `infisical:github` | the key name without the field suffix |
| `list_items()` → `VaultItemMeta(kind="login", identifier, allowed_origins, has_otp)` | `GET /api/v4/secrets?viewSecretValue=false` (key names only) + `username` and `origins` by key |
| `get_meta(handle)` | one key listing + that item's `username` and `origins` (3 requests; never the whole folder) |
| `resolve_password(handle)` | `GET /api/v4/secrets/github.password`, once per fill |
| `resolve_otp(handle)` | `.otp` present → `GET <otp_vault_url>/v1/totp/code/<name>` (`X-Vault-Token`); else `.totp` → current RFC 6238 code via Hermes' `totp_now` |

Rules the backend applies:

- An item is a login only if `<item>.username` exists; items without a usable `origins` entry are not
  listed (nothing could ever match them). `has_otp` is true when an `otp` or `totp` key exists.
- `allowed_origins` is the exact list from `origins`, normalized by Hermes' `normalize_origin`
  (default ports dropped, case folded, paths ignored), unparseable entries skipped. No wildcard or
  subdomain is ever inferred. Cover every origin the sign-in flow passes through (the SSO/MFA host too):
  a missing origin is a refused fill, which is the intended fail-closed behavior.
- Listing never reads a password or a seed: the key listing asks for `viewSecretValue=false` and only
  `username`/`origins` values are fetched. The `otp` key name is read only in `resolve_otp`.
- The OTP vault key name is `[A-Za-z0-9._-]+` (no path, so `totp/keys/…` can never be requested) and the
  vault is reached only over https or loopback http: the scoped token is never sent over plain http.
  Codes must be 6–8 digits; anything else is a fixed-text error and is never typed into a form.
- Keys with other suffixes, keys without a separator, and keys whose item part is not a plain name
  (`a.b.password`, `bad name.username`) are ignored, so no handle can be a prefix of another. Only the
  folder itself is listed (`includeImports=false`); the folder may not contain `..`.

## Per-host configuration

Infisical side: one project, one environment, one folder; one **Machine Identity per Hermes host**
with Universal Auth and a read-only role on that project / environment / folder (revoking the identity
revokes the host). Shared folder access for everyone filling logins; every read lands in Infisical's
audit log.

Hermes side, in the profile's `config.yaml` and the host env (or the profile's `~/.hermes/.env`):

```yaml
vault:
  infisical:
    enabled: true          # exactly true: installed code is never enabled automatically
    url: https://app.infisical.com       # or INFISICAL_URL; self-hosted: https://infisical.internal
    project_id: "<project id>"           # or INFISICAL_PROJECT_ID
    environment: prod                    # environment slug; or INFISICAL_ENV
    folder: browser-logins               # default /browser-logins; no ".."
    client_id_env: INFISICAL_CLIENT_ID       # optional: names of the env vars below
    client_secret_env: INFISICAL_CLIENT_SECRET
    otp_vault_url: https://bao.example.test  # optional: OpenBao/Vault TOTP engine; or BAO_ADDR / OPENBAO_ADDR
    otp_vault_token_env: OPENBAO_AGENT_TOKEN # optional: name of the env var holding the scoped vault token
```

```bash
INFISICAL_CLIENT_ID=...        # the host's Machine Identity (Universal Auth)
INFISICAL_CLIENT_SECRET=...
# or, for a simple setup, a static token (Token Auth) and no client credentials:
INFISICAL_TOKEN=...
# only for items with an .otp field: the scoped OTP-vault token (allow-listed on totp/code/<name> read)
OPENBAO_AGENT_TOKEN=...
```

The OTP vault is the existing OpenBao TOTP engine pattern: seeds live under `totp/keys/<name>`, the agent
token is allow-listed per key (`path "totp/code/<name>" { capabilities = ["read"] }`, no broad denies),
and the token itself is kept in Infisical and injected into the Hermes env. The backend only ever
requests `totp/code/<name>`; `totp/keys/*` is neither requested nor reachable with such a policy.

Credentials are read through Hermes' profile secret scope (`agent.secret_scope.get_secret_str`), never
from a value in `config.yaml`; the config file wins over the env for `url` / `project_id` /
`environment` / `folder`. Configuration is read on every call, so a profile switch or edit takes
effect without a restart; the constructor does no I/O. One exception: inside `fill_context()` — the
span Hermes enters around a fill, after the origin pre-check — every call returns the snapshot taken
at entry, so the metadata re-check and the secret read can never come from two different folders.

Authentication (stdlib `urllib` only, no new dependencies; endpoints checked against the Infisical API
reference, 2026-12):

- `POST /api/v1/auth/universal-auth/login` `{clientId, clientSecret}` → `accessToken`, `expiresIn`
  (seconds). The token lives in memory only, is renewed through `POST /api/v1/auth/token/renew`
  60 s before it expires, and a refused renewal (past `accessTokenMaxTTL`, revoked) falls back to a
  fresh login. A token is bound to the `(url, client id)` it was minted for and is never sent to
  another host or identity. `INFISICAL_TOKEN` is used as-is (never renewed).
- Secret reads use `GET /api/v4/secrets` and `GET /api/v4/secrets/{secretName}` with `projectId`,
  `environment`, `secretPath`; the key name is percent-encoded in the path (`github.password`).
- One-time codes: when an item has an `.otp` key, `GET {otp_vault_url}/v1/totp/code/{name}` with
  `X-Vault-Token` (Vault-style TOTP engine); the response must carry a 6–8 digit `data.code`. The vault
  URL must be https or loopback http, the key name must be `[A-Za-z0-9._-]+`, and the token is read from
  the env per call (never cached, never logged).
- Redirects are never followed (a 3xx would forward the bearer token or a login body elsewhere) and
  proxy environment variables are ignored (the opener has no proxy handler).
- Every failure is a fixed-text `InfisicalBackendError` raised outside the `except` (no body, no
  value, no token, no code, no exception chain): `Infisical is unreachable.`, `Infisical rejected the
  credentials.`, `Infisical denied access to the project, environment or folder.`, `Infisical secret
  not found.`, `Infisical request failed.`, `Infisical returned an unexpected response.`, plus
  fixed messages for unconfigured hosts, empty passwords, unusable seeds, and the OTP vault
  (`The OTP vault is not configured…`, `…must be https or loopback http…`, `rejected the token.`,
  `denied access to this TOTP key.`, `has no such TOTP key.`, `returned an unexpected response.`,
  `is unreachable.`). Nothing is logged except one fixed debug line on a refused renewal.

## The provenance gate (who may register this backend)

Hermes only accepts `ctx.register_login_backend` from a plugin that is **bundled with Hermes** or
**installed from the Hermes plugin catalog at `tier: verified` (published by the password-manager
vendor) or `tier: official` (maintained by Nous), at the catalog's reviewed pin**. Provenance is read
from Hermes' own install record (`plugins/.install-metadata.json`), never from a file inside the
plugin, and no config key relaxes it. Everything else is refused at registration with a log line:

- a directory dropped into `~/.hermes/plugins/` by hand (what `hermes plugins doctor` stages, too),
- a Git URL install, a `community` catalog entry, an install moved off its pin with `--ref`,
  `--allow-removed`, a project `.hermes/plugins` dir, a pip entry-point plugin.

```
Plugin 'infisical-logins' login backend rejected: password-manager login backends are accepted only
from plugins bundled with Hermes or installed from the Hermes plugin catalog at tier verified or
official (published by the password-manager vendor itself or by Nous); this plugin was not installed
from the Hermes plugin catalog (a local directory or Git URL install)
```

Once admitted, Hermes wraps the backend in its core-owned `PluginLoginBackend`: the backend stays off
until `vault.infisical.enabled: true`, only ever sees `infisical:` handles, its `list_items()` output
is copied into core `VaultItemMeta` objects, and any exception it raises becomes
`The infisical login backend failed.`. Fills go through the same exact-origin pre-check, in-page
re-assertion, supervisor CDP write and redaction as built-in items. Registration is refused under
`plugins.isolation: host` (the fill context is server-local). The existing community `infisical`
catalog plugin is a *SecretSource* (environment variables) and is unrelated.

So using this for real needs one catalog admission (`verified` from Infisical, or `official` via Nous),
not a Hermes core change.

## Limitations

- **Key layout:** item names are `[A-Za-z0-9_-]+` and fields are dot-separated; a nested or oddly named
  key is ignored rather than guessed at. Changing the separator is one constant (`_SEPARATOR`).
- **Values must be single-line.** Infisical returns multi-line secret values base64-encoded unless
  `skipMultilineEncoding` is set; the backend does not decode. Passwords, usernames, seeds and origin
  lists are single-line anyway.
- No caching: every `list_items()` re-lists the folder and re-reads `username` and `origins` per item
  (1 + 2 requests per item); `get_meta()` reads one item only (3 requests); a fill is one login (cached
  per process), one metadata read, one password read.
- `identifier_type` is always `username` (no email/phone classification), `created_at` is empty,
  labels are the item names. The listing is not paginated (one folder of logins is small).
- TLS uses the system trust store; no custom CA or timeout configuration (30 s per request); proxies
  are ignored.
- The token is per process and memory-only; `INFISICAL_TOKEN` cannot be renewed and must outlive the
  process. Personal (per-user) secret overrides are not read (`type=shared`).
- A password key with an empty value, a `totp` key that is blank or unusable, an `otp` key that is not a
  plain key name, or an OTP-vault answer that is not a 6–8 digit code is a fixed-text error, not an
  empty fill or a made-up code.

## Development

```bash
# tests (no network: a fake stands in for the urllib opener; Hermes core comes from the reference
# checkout, named by HERMES_REFERENCE_CHECKOUT or the default path in the test). pytest when available,
# otherwise unittest; the module is skipped when the checkout cannot be imported.
HERMES_REFERENCE_CHECKOUT=/path/to/hermes-agent \
  /path/to/hermes-agent/.venv/bin/python -m pytest tests -q
HERMES_REFERENCE_CHECKOUT=/path/to/hermes-agent \
  /path/to/hermes-agent/.venv/bin/python -m unittest discover -s tests

# the same discovery, manifest parser, import and register(ctx) Hermes runs, in a temporary HERMES_HOME
hermes plugins doctor /path/to/hermes-infisical-logins --ci
```

`doctor` reports `OK: runtime discovery, manifest parsing, import, and registration passed` with
`0 tool(s), 0 hook(s)` — a login backend is neither — and logs the provenance refusal above at WARNING,
because doctor stages the plugin as a local directory. That line is the gate working, not a defect.

Files: `plugin.yaml` (no tools, no hooks), `__init__.py` (`register(ctx)`, guarded with
`hasattr(ctx, "register_login_backend")` for older cores), `infisical_backend.py`
(`InfisicalLoginBackend`, `InfisicalBackendError`), `tests/test_infisical_backend.py`.
