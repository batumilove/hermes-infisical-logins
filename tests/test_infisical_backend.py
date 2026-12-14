"""InfisicalLoginBackend against a fake Infisical API: no network, no real secrets.

Runs under pytest or ``python -m unittest``. The fake replaces the module's urllib opener (its one
HTTP seam), so the real ``_request`` is exercised too: status mapping, fixed-text errors without a
body or an exception chain, JSON handling. Hermes core (``LoginBackend``, ``VaultItemMeta``, the
registry, the manifest parser) comes from the reference checkout named by ``HERMES_REFERENCE_CHECKOUT``;
tests that need it are skipped when it is unavailable.
"""

from __future__ import annotations

import dataclasses
import importlib.util
import io
import json
import os
import sys
import time
import unittest
import urllib.error
import urllib.parse
from pathlib import Path
from unittest.mock import patch

REFERENCE = os.environ.get("HERMES_REFERENCE_CHECKOUT") or (
    "/home/developer/.t3/scratch/2026-11-25-handoff-mattermost-cron-reports-must-16056672/ha-hardening-16056672")
PLUGIN_DIR = Path(__file__).resolve().parent.parent

for path in (str(PLUGIN_DIR), REFERENCE):
    if path not in sys.path:
        sys.path.insert(0, path)

try:
    from agent.vault_backends.base import LoginBackend
    from agent.vault_store import VaultItemMeta, totp_now
    import agent.secret_scope  # noqa: F401 - the config seam the backend reads env vars through
    import hermes_cli.config  # noqa: F401
except ImportError:  # pragma: no cover - no Hermes checkout beside the plugin
    raise unittest.SkipTest("hermes-agent reference checkout unavailable (HERMES_REFERENCE_CHECKOUT)")


def _load_plugin():
    """Import the plugin package the way Hermes' loader does (directory spec, relative imports)."""
    name = "hermes_plugins.infisical_logins_test"
    spec = importlib.util.spec_from_file_location(
        name, PLUGIN_DIR / "__init__.py", submodule_search_locations=[str(PLUGIN_DIR)])
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


PLUGIN = _load_plugin()
MODULE = importlib.import_module(PLUGIN.__name__ + ".infisical_backend")  # via the package's own __path__
InfisicalLoginBackend = MODULE.InfisicalLoginBackend
REAL_OPENER = MODULE._OPENER  # the plugin's own urllib opener, before any test replaces it
InfisicalBackendError = MODULE.InfisicalBackendError

URL = "https://infisical.example.test"
PROJECT = "proj-1"
ENVIRONMENT = "prod"
FOLDER = "/browser-logins"
CLIENT_ID, CLIENT_SECRET = "client-id-test", "client-secret-test"
STATIC_TOKEN = "st.static-test-token"
# OpenBao/Vault-style TOTP engine standing in for bao.batumi.works
OTP_URL = "https://bao.example.test"
OTP_TOKEN = "s.otp-vault-scoped-token-test"
OTP_KEY, OTP_CODE = "amazon-woot", "135711"
# base32("12345678901234567890"): the RFC 6238 Appendix B SHA-1 key. T=59 -> 94287082 (8 digits).
SEED, RFC_T, RFC_CODE = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59, "287082"

GITHUB_PASSWORD, BANK_PASSWORD = "pw-github-canary-7", "pw-bank-canary-8"
SECRETS = {
    f"{FOLDER}/github.username": "alice",
    f"{FOLDER}/github.password": GITHUB_PASSWORD,
    f"{FOLDER}/github.origins": "https://github.com:443, https://Example.com/, https://gist.github.com",
    f"{FOLDER}/bank.username": "bob",
    f"{FOLDER}/bank.password": BANK_PASSWORD,
    f"{FOLDER}/bank.totp": SEED,
    f"{FOLDER}/bank.origins": "https://bank.example",
    f"{FOLDER}/shop.password": "pw-shop-canary-9",   # no username key: not a login
    f"{FOLDER}/shop.origins": "https://shop.example",
    f"{FOLDER}/noorigin.username": "carol",           # no origins: can never match a page
    f"{FOLDER}/noorigin.password": "pw-noorigin-canary-6",
    f"{FOLDER}/API_KEY": "api-key-canary-5",          # not an <item>.<field> key at all
    f"{FOLDER}/a.b.username": "dave",                 # two separators: not an item name
    f"{FOLDER}/a.b.password": "pw-nested-canary-10",
    f"{FOLDER}/a.b.origins": "https://nested.example",
    f"{FOLDER}/bad name.username": "erin",            # a space: not an item name
    f"{FOLDER}/bad name.password": "pw-badname-canary-11",
    f"{FOLDER}/bad name.origins": "https://badname.example",
}
SECRET_VALUES = tuple(v for k, v in SECRETS.items() if k.endswith((".password", ".totp"))) + (SECRETS[f"{FOLDER}/API_KEY"],)


class FakeResponse:
    status = 200

    def __init__(self, payload):
        self._raw = json.dumps(payload).encode("utf-8")

    def read(self):
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeInfisical:
    """The four endpoints the backend uses, standing in for ``infisical_backend._OPENER``.

    ``secrets`` maps a full key path to its value. ``status``/``body`` force the next request to fail
    with that HTTP status carrying ``body`` (which must never surface). Every request is recorded as
    ``(method, url, Authorization header, JSON body)``.
    """

    def __init__(self, secrets, *, expires_in=3600):
        self.secrets = dict(secrets)
        self.expires_in = expires_in
        self.calls = []
        self.logins = 0
        self.renews = 0
        self.tokens = set()
        self.status, self.body, self.renew_status = 0, "", 0
        self.otp_status, self.otp_payload = 0, None

    def _http_error(self, url, status, body):
        raise urllib.error.HTTPError(url, status, "error", None, io.BytesIO(body.encode("utf-8")))

    def open(self, request, timeout=None):
        method, url = request.get_method(), request.full_url
        body = json.loads(request.data.decode("utf-8")) if request.data else None
        auth = request.get_header("Authorization")
        self.calls.append((method, url, auth, body))
        if self.status:
            status, self.status, text = self.status, 0, self.body
            self._http_error(url, status, text)
        parsed = urllib.parse.urlsplit(url)
        if url.startswith(OTP_URL + "/"):
            # the OTP vault: X-Vault-Token, only totp/code/<name>; the seed is never served
            if auth is not None or request.get_header("X-vault-token") != OTP_TOKEN:
                self._http_error(url, 401, "canary-otp-unauth-body")
            if self.otp_status:
                self._http_error(url, self.otp_status, "canary-otp-body")
            if method == "GET" and parsed.path == "/v1/totp/code/" + OTP_KEY:
                return FakeResponse(self.otp_payload or {"data": {"code": OTP_CODE}})
            self._http_error(url, 404, "canary-otp-not-found-body")
        if method == "POST" and parsed.path == "/api/v1/auth/universal-auth/login":
            if body != {"clientId": CLIENT_ID, "clientSecret": CLIENT_SECRET}:
                self._http_error(url, 401, '{"message":"canary-login-body"}')
            self.logins += 1
            token = f"ua.token-{self.logins}"
            self.tokens.add(token)
            return FakeResponse({"accessToken": token, "expiresIn": self.expires_in,
                                 "accessTokenMaxTTL": 43200, "tokenType": "Bearer"})
        if method == "POST" and parsed.path == "/api/v1/auth/token/renew":
            self.renews += 1
            if self.renew_status or body.get("accessToken") not in self.tokens:
                self._http_error(url, self.renew_status or 401, "canary-renew-body")
            token = f"ua.token-{self.logins}-r{self.renews}"
            self.tokens.add(token)
            return FakeResponse({"accessToken": token, "expiresIn": self.expires_in,
                                 "accessTokenMaxTTL": 43200, "tokenType": "Bearer"})
        if not auth or not auth.startswith("Bearer ") or auth[7:] not in self.tokens | {STATIC_TOKEN}:
            self._http_error(url, 401, "canary-unauth-body")
        query = urllib.parse.parse_qs(parsed.query)
        scope = {"projectId": PROJECT, "environment": ENVIRONMENT,
                 "secretPath": query.get("secretPath", ["/"])[0]}
        if method == "GET" and parsed.path == "/api/v4/secrets":
            assert query["viewSecretValue"] == ["false"], "listing must not ask for secret values"
            prefix = scope["secretPath"].rstrip("/") + "/"
            return FakeResponse({"secrets": [{"secretKey": key[len(prefix):], "secretValue": "", "secretValueHidden": True}
                                             for key in self.secrets if key.startswith(prefix)]})
        if method == "GET" and parsed.path.startswith("/api/v4/secrets/"):
            key = scope["secretPath"].rstrip("/") + "/" + urllib.parse.unquote(parsed.path[len("/api/v4/secrets/"):])
            if key not in self.secrets:
                self._http_error(url, 404, '{"message":"canary-not-found-body"}')
            return FakeResponse({"secret": {"secretKey": key.rsplit("/", 1)[-1], "secretValue": self.secrets[key]}})
        raise AssertionError(f"unexpected request {method} {url}")


class RaisingOpener:
    def __init__(self, exc):
        self.exc = exc

    def open(self, request, timeout=None):
        raise self.exc


class RaisingOpenerFor:
    """Route requests under ``prefix`` to a transport failure; everything else goes to ``inner``."""

    def __init__(self, inner, exc, prefix):
        self.inner, self.exc, self.prefix = inner, exc, prefix

    def open(self, request, timeout=None):
        if request.full_url.startswith(self.prefix):
            raise self.exc
        return self.inner.open(request, timeout=timeout)


class WiredCase(unittest.TestCase):
    """A backend wired to the fake Infisical: ``CONFIG`` is ``vault.infisical``, ``ENVVARS`` the host env."""
    CONFIG = {"url": URL, "project_id": PROJECT, "environment": ENVIRONMENT, "folder": "browser-logins"}
    ENVVARS = {"INFISICAL_CLIENT_ID": CLIENT_ID, "INFISICAL_CLIENT_SECRET": CLIENT_SECRET}

    def setUp(self):
        self.config_section = dict(self.CONFIG)
        self.envvars = dict(self.ENVVARS)
        self.fake = FakeInfisical(SECRETS)
        for p in (
            patch.object(MODULE, "_OPENER", self.fake),
            patch("hermes_cli.config.load_config_readonly",
                  lambda: {"vault": {"infisical": self.config_section}}),
            patch("agent.secret_scope.get_secret_str",
                  lambda name, default="": self.envvars.get(name, default)),
        ):
            p.start()
            self.addCleanup(p.stop)
        self.backend = InfisicalLoginBackend()

    def _calls_to(self, fragment):
        return [c for c in self.fake.calls if fragment in c[1]]


class BackendCase(WiredCase):
    """Universal Auth: client id/secret from the env, one login, the token renewed near expiry."""

    # -- contract -----------------------------------------------------------

    def test_constructor_does_no_io(self):
        with patch("hermes_cli.config.load_config_readonly", side_effect=AssertionError("config read too early")):
            backend = InfisicalLoginBackend()
        self.assertEqual(self.fake.calls, [])
        self.assertIsInstance(backend, LoginBackend)
        self.assertEqual((backend.name, backend.prefix, backend.display_name), ("infisical", "infisical:", "Infisical"))
        self.assertIs(backend.needs_unlock, False)
        self.assertTrue(backend.is_unlocked())

    def test_list_items_returns_metadata_only(self):
        items = self.backend.list_items()
        by_id = {m.id: m for m in items}
        self.assertEqual(sorted(by_id), ["infisical:bank", "infisical:github"])  # shop/noorigin are not logins
        github = by_id["infisical:github"]
        self.assertEqual((github.kind, github.label, github.identifier, github.identifier_type),
                         ("login", "github", "alice", "username"))
        self.assertFalse(github.has_otp)
        self.assertTrue(by_id["infisical:bank"].has_otp)
        dumped = json.dumps([dataclasses.asdict(m) for m in items]) + json.dumps([m.to_dict() for m in items])
        for value in SECRET_VALUES:
            self.assertNotIn(value, dumped)
        requested = [c[1] for c in self.fake.calls]
        self.assertEqual(sum("viewSecretValue=false" in url for url in requested), 1)
        self.assertFalse([u for u in requested if ".password" in u or ".totp" in u], requested)
        self.assertEqual(len([u for u in requested if ".origins" in u]), 2)  # github + bank only
        self.assertEqual(len([u for u in requested if ".username" in u]), 2)

    def test_item_names_are_whole_names(self):
        """Only ``<item>.<field>`` with a plain item name is a login; a nested or odd key is never an item."""
        self.assertEqual(sorted(m.id for m in self.backend.list_items()), ["infisical:bank", "infisical:github"])
        self.assertIsNone(self.backend.get_meta("infisical:a.b"))
        self.assertIsNone(self.backend.get_meta("infisical:bad name"))
        for handle in ("infisical:a.b", "infisical:github.password", "infisical:", "infisical:../github"):
            with self.subTest(handle=handle), self.assertRaises(InfisicalBackendError) as ctx:
                self.backend.resolve_password(handle)
            self.assertEqual(str(ctx.exception), "Not an Infisical login handle.")
        self.assertFalse([c for c in self.fake.calls if "a.b" in c[1] or "bad%20name" in c[1]])

    def test_get_meta_reads_one_item_only(self):
        """A fill's metadata read is one key listing plus the item's username and origins — not the folder."""
        self.assertEqual(self.backend.get_meta("infisical:bank").identifier, "bob")
        reads = [c[1] for c in self.fake.calls if c[0] == "GET"]
        self.assertEqual(sum("viewSecretValue=false" in u for u in reads), 1)
        self.assertEqual(len([u for u in reads if "bank.origins" in u]), 1)
        self.assertEqual(len([u for u in reads if "bank.username" in u]), 1)
        self.assertFalse([u for u in reads if "github" in u or ".password" in u or ".totp" in u], reads)

    def test_allowed_origins_are_exact_and_normalized(self):
        github = self.backend.get_meta("infisical:github")
        self.assertEqual(github.allowed_origins, ("https://github.com", "https://example.com", "https://gist.github.com"))
        self.assertEqual(github.origin, "https://github.com")
        for inferred in ("https://login.github.com", "https://*.github.com", "http://github.com"):
            self.assertNotIn(inferred, github.allowed_origins)
        self.fake.secrets[f"{FOLDER}/github.origins"] = (
            "https://a.example:8443, https://B.example:443/path?q=1 , http://c.example:80, garbage, https://a.example")
        self.assertEqual(self.backend.get_meta("infisical:github").allowed_origins,
                         ("https://a.example:8443", "https://b.example", "http://c.example", "https://a.example"))

    def test_ids_are_namespaced(self):
        items = self.backend.list_items()
        self.assertTrue(all(m.id.startswith("infisical:") for m in items))
        self.assertEqual([m.id for m in items if m.label == "github"], ["infisical:github"])  # no folder, no field
        self.assertTrue(self.backend.owns("infisical:github"))
        self.assertFalse(self.backend.owns("op:github") or self.backend.owns("vault_abc") or self.backend.owns("bw:github"))
        self.assertIsNone(self.backend.get_meta("op:github"))
        self.assertIsNone(self.backend.get_meta("infisical:ghost"))

    def test_resolve_password_fetched_once_per_fill(self):
        self.assertEqual(self.backend.resolve_password("infisical:github"), GITHUB_PASSWORD)
        self.assertEqual(len(self._calls_to("github.password")), 1)
        self.assertEqual(self.fake.logins, 1)
        self.assertEqual(self.fake.calls[0][:2], ("POST", URL + "/api/v1/auth/universal-auth/login"))
        self.assertEqual(self.fake.calls[0][3], {"clientId": CLIENT_ID, "clientSecret": CLIENT_SECRET})
        self.assertEqual(self.fake.calls[1][2], "Bearer ua.token-1")
        self.assertEqual(self.backend.resolve_password("infisical:github"), GITHUB_PASSWORD)
        self.assertEqual(len(self._calls_to("github.password")), 2)
        self.assertEqual((self.fake.logins, self.fake.renews), (1, 0))  # the token is reused

    def test_resolve_otp_at_a_frozen_time(self):
        with patch.object(MODULE, "_now", return_value=float(RFC_T)):
            self.assertEqual(self.backend.resolve_otp("infisical:bank"), RFC_CODE)
        self.assertEqual(MODULE._totp_stdlib(SEED, float(RFC_T)), RFC_CODE)  # independent of the backend
        self.assertEqual(totp_now(SEED, at=RFC_T), RFC_CODE)  # and the core helper it defers to
        self.assertEqual(len(self._calls_to("bank.totp")), 1)
        # otpauth:// with non-default parameters goes through the core helper's parser
        self.fake.secrets[f"{FOLDER}/bank.totp"] = f"otpauth://totp/bank?secret={SEED}&digits=8"
        with patch.object(MODULE, "_now", return_value=float(RFC_T)):
            self.assertEqual(self.backend.resolve_otp("infisical:bank"), "94287082")
        # without the core helper the stdlib fallback computes the same code and refuses the same bad seed
        with patch.object(MODULE, "_core_totp_now", None), patch.object(MODULE, "_now", return_value=float(RFC_T)):
            self.assertIsNone(self.backend.resolve_otp("infisical:github"))  # no seed stored -> the user is asked
            self.fake.secrets[f"{FOLDER}/bank.totp"] = SEED
            self.assertEqual(self.backend.resolve_otp("infisical:bank"), RFC_CODE)
            self.fake.secrets[f"{FOLDER}/bank.totp"] = "not-a-seed!"
            with self.assertRaises(InfisicalBackendError) as ctx:
                self.backend.resolve_otp("infisical:bank")
            self.assertEqual(str(ctx.exception), "Infisical login has an invalid authenticator key.")
        # an unusable seed is the same fixed-text error under the core helper
        with self.assertRaises(InfisicalBackendError) as ctx:
            self.backend.resolve_otp("infisical:bank")
        self.assertEqual(str(ctx.exception), "Infisical login has an invalid authenticator key.")
        self.assertNotIn("not-a-seed", str(ctx.exception))
        # a present but blank seed is a misconfiguration, never a meaningless code
        for blank in ("", "   "):
            self.fake.secrets[f"{FOLDER}/bank.totp"] = blank
            for helper in (MODULE._core_totp_now, None):
                with self.subTest(seed=blank, helper=helper), patch.object(MODULE, "_core_totp_now", helper):
                    with self.assertRaises(InfisicalBackendError) as ctx:
                        self.backend.resolve_otp("infisical:bank")
                    self.assertEqual(str(ctx.exception), "Infisical login has an invalid authenticator key.")

    # -- fixed-text failures ------------------------------------------------

    def test_missing_key_is_a_fixed_error(self):
        with self.assertRaises(InfisicalBackendError) as ctx:
            self.backend.resolve_password("infisical:ghost")
        exc = ctx.exception
        self.assertEqual((str(exc), exc.status), ("Infisical secret not found.", 404))
        self.assertNotIn("canary", str(exc))
        self.assertIsNone(exc.__cause__)
        self.assertIsNone(exc.__context__)
        self.assertEqual(len(self._calls_to("ghost.password")), 1)

    def test_http_failures_carry_fixed_text_only(self):
        cases = ((401, "Infisical rejected the credentials."),
                 (403, "Infisical denied access to the project, environment or folder."),
                 (500, "Infisical request failed."),
                 (302, "Infisical redirected the request; redirects are never followed."))
        for status, text in cases:
            with self.subTest(status=status):
                self.fake.status, self.fake.body = status, "canary-body-must-not-leak"
                with self.assertRaises(InfisicalBackendError) as ctx:
                    self.backend.resolve_password("infisical:github")
                self.assertEqual((str(ctx.exception), ctx.exception.status), (text, status))
                self.assertNotIn("canary", str(ctx.exception))
                self.assertIsNone(ctx.exception.__context__)
        self.assertEqual(self.fake.status, 0)  # every forced status was consumed

    def test_transport_failures_and_bad_payloads(self):
        for exc in (urllib.error.URLError("canary-host"), ConnectionResetError("canary-reset"),
                    MODULE.http.client.BadStatusLine("canary-line")):
            with self.subTest(exc=type(exc).__name__), patch.object(MODULE, "_OPENER", RaisingOpener(exc)):
                with self.assertRaises(InfisicalBackendError) as ctx:
                    self.backend.list_items()
                self.assertEqual(str(ctx.exception), "Infisical is unreachable.")
                self.assertIsNone(ctx.exception.__context__)
        self.config_section["url"] = "unknown-scheme://infisical"  # the real opener: no handler, no socket
        with patch.object(MODULE, "_OPENER", REAL_OPENER):
            with self.assertRaises(InfisicalBackendError) as ctx:
                self.backend.list_items()
        self.assertEqual(str(ctx.exception), "Infisical is unreachable.")
        self.config_section["url"] = URL
        with patch.object(self.backend, "_request", return_value={"secrets": "canary-not-a-list"}):
            with self.assertRaises(InfisicalBackendError) as ctx:
                self.backend.list_items()
        self.assertEqual(str(ctx.exception), "Infisical returned an unexpected response.")
        with patch.object(self.backend, "_request", return_value={"secret": {"secretValue": 42}}):
            with self.assertRaises(InfisicalBackendError) as ctx:
                self.backend.resolve_password("infisical:github")
        self.assertEqual(str(ctx.exception), "Infisical returned an unexpected response.")

    def test_login_refused_and_empty_password(self):
        self.envvars["INFISICAL_CLIENT_SECRET"] = "wrong"
        with self.assertRaises(InfisicalBackendError) as ctx:
            self.backend.list_items()
        self.assertEqual((str(ctx.exception), ctx.exception.status), ("Infisical rejected the credentials.", 401))
        self.envvars["INFISICAL_CLIENT_SECRET"] = CLIENT_SECRET
        self.fake.secrets[f"{FOLDER}/github.password"] = ""
        with self.assertRaises(InfisicalBackendError) as ctx:
            self.backend.resolve_password("infisical:github")
        self.assertEqual(str(ctx.exception), "Infisical login has an empty password.")
        with self.assertRaises(InfisicalBackendError) as ctx:
            self.backend.resolve_password("op:github")
        self.assertEqual(str(ctx.exception), "Not an Infisical login handle.")

    # -- token lifecycle ----------------------------------------------------

    def test_token_renewed_near_expiry(self):
        self.backend.resolve_password("infisical:github")
        self.backend._token_expires_at = time.monotonic() + 10  # inside the 60 s renewal margin
        self.assertEqual(self.backend.resolve_password("infisical:bank"), BANK_PASSWORD)
        self.assertEqual((self.fake.logins, self.fake.renews), (1, 1))
        renew = self._calls_to("/api/v1/auth/token/renew")[0]
        self.assertEqual((renew[0], renew[2], renew[3]), ("POST", None, {"accessToken": "ua.token-1"}))
        self.assertEqual(self.fake.calls[-1][2], "Bearer ua.token-1-r1")  # the renewed token signs the read
        # a token travels only as a header on secret reads, never inside a request body
        self.assertNotIn("ua.token-1-r1", json.dumps([c[3] for c in self.fake.calls if c[3] is not None]))

    def test_renewal_refused_falls_back_to_login(self):
        self.backend.resolve_password("infisical:github")
        self.backend._token_expires_at = time.monotonic() + 10
        self.fake.renew_status = 401
        self.assertEqual(self.backend.resolve_password("infisical:bank"), BANK_PASSWORD)
        self.assertEqual((self.fake.logins, self.fake.renews), (2, 1))
        self.assertEqual(self.fake.calls[-1][2], "Bearer ua.token-2")

    def test_token_is_never_sent_to_another_host_or_identity(self):
        self.backend.resolve_password("infisical:github")
        self.assertEqual(self.fake.calls[-1][2], "Bearer ua.token-1")
        self.config_section["url"] = "https://other.example.test"
        self.backend.resolve_password("infisical:github")
        to_other = [c for c in self.fake.calls if c[1].startswith("https://other.example.test")]
        self.assertEqual(to_other[0][0], "POST")  # a fresh login, never the old token
        self.assertNotIn("Bearer ua.token-1", [c[2] for c in to_other])
        self.assertEqual(to_other[-1][2], "Bearer ua.token-2")
        self.envvars["INFISICAL_CLIENT_ID"] = "other-identity"  # the fake knows one identity only
        with self.assertRaises(InfisicalBackendError) as ctx:
            self.backend.resolve_password("infisical:github")
        self.assertEqual(str(ctx.exception), "Infisical rejected the credentials.")
        self.assertEqual(self._calls_to("/api/v1/auth/universal-auth/login")[-1][3]["clientId"], "other-identity")

    # -- configuration ------------------------------------------------------

    def test_unconfigured_is_a_fixed_error(self):
        self.config_section.clear()
        self.envvars.clear()
        with self.assertRaises(InfisicalBackendError) as ctx:
            self.backend.list_items()
        self.assertEqual(str(ctx.exception), MODULE._NOT_CONFIGURED)
        self.envvars.update({"INFISICAL_URL": URL, "INFISICAL_PROJECT_ID": PROJECT, "INFISICAL_ENV": ENVIRONMENT})
        with self.assertRaises(InfisicalBackendError) as ctx:
            self.backend.list_items()
        self.assertEqual(str(ctx.exception), MODULE._NO_CREDENTIALS)
        self.assertEqual(self.fake.calls, [])

    def test_env_only_configuration_and_custom_env_names(self):
        self.config_section.clear()
        self.config_section.update({"client_id_env": "MY_ID", "client_secret_env": "MY_SECRET"})
        self.envvars = {"INFISICAL_URL": URL + "/", "INFISICAL_PROJECT_ID": PROJECT, "INFISICAL_ENV": ENVIRONMENT,
                        "MY_ID": CLIENT_ID, "MY_SECRET": CLIENT_SECRET}
        items = self.backend.list_items()  # env only: the folder defaults to /browser-logins
        self.assertEqual([m.identifier for m in items if m.id == "infisical:github"], ["alice"])
        self.assertEqual(self.fake.calls[0][1], URL + "/api/v1/auth/universal-auth/login")  # trailing slash dropped
        self.assertIn("secretPath=%2Fbrowser-logins&viewSecretValue=false", self._calls_to("/api/v4/secrets?")[0][1])

    def test_folder_is_normalized_and_cannot_escape(self):
        self.assertEqual(MODULE._folder("/browser-logins/"), "/browser-logins")
        self.assertEqual(MODULE._folder("/a/./b/"), "/a/b")
        self.config_section["folder"] = "/browser-logins/../other"
        with self.assertRaises(InfisicalBackendError) as ctx:
            self.backend.list_items()
        self.assertEqual(str(ctx.exception), "Infisical folder is invalid.")
        self.assertEqual(self.fake.calls, [])  # refused before any request

    def test_fill_context_freezes_the_configuration(self):
        with self.backend.fill_context():
            self.config_section["folder"] = "/elsewhere"
            self.assertEqual(self.backend._config()["folder"], FOLDER)  # the snapshot from entry
        self.assertEqual(self.backend._config()["folder"], "/elsewhere")  # released on exit
        with self.assertRaises(RuntimeError):
            with self.backend.fill_context():
                raise RuntimeError("fill failed")
        self.assertEqual(self.backend._config()["folder"], "/elsewhere")  # released on error too

    def test_transport_hardening(self):
        # a 3xx is answered with fixed text and the redirect target is never requested
        self.assertIsNone(MODULE._NoRedirect().redirect_request(None, None, 302, "Found", {}, "https://evil.example"))
        self.assertFalse([c for c in self.fake.calls])
        # proxy environment variables never route the bearer token or the login body: the empty
        # ProxyHandler keeps build_opener from adding the env-reading default (and registers nothing)
        self.assertFalse([h for h in REAL_OPENER.handlers
                          if isinstance(h, urllib.request.ProxyHandler) and h.proxies])
        self.assertTrue(any(isinstance(h, MODULE._NoRedirect) for h in REAL_OPENER.handlers))


class OtpVaultCase(WiredCase):
    """``<item>.otp`` names a key in an OpenBao/Vault TOTP engine: the code comes from ``totp/code/<name>``,
    the seed never leaves the vault, and a stored ``.totp`` seed is only the fallback."""

    CONFIG = {"url": URL, "project_id": PROJECT, "environment": ENVIRONMENT, "folder": "browser-logins",
              "otp_vault_url": OTP_URL}
    ENVVARS = {"INFISICAL_CLIENT_ID": CLIENT_ID, "INFISICAL_CLIENT_SECRET": CLIENT_SECRET,
               "OPENBAO_AGENT_TOKEN": OTP_TOKEN}

    def setUp(self):
        super().setUp()
        self.fake.secrets.update({f"{FOLDER}/woot.username": "wouter", f"{FOLDER}/woot.password": "pw-woot-canary-12",
                                  f"{FOLDER}/woot.otp": OTP_KEY, f"{FOLDER}/woot.origins": "https://www.amazon.com"})
        self.fake.calls.clear()

    def _otp_calls(self):
        return [c for c in self.fake.calls if c[1].startswith(OTP_URL)]

    def test_code_comes_from_the_vault_not_a_seed(self):
        self.assertEqual(self.backend.resolve_otp("infisical:woot"), OTP_CODE)
        calls = self._otp_calls()
        self.assertEqual([(c[0], c[1], c[2], c[3]) for c in calls],
                         [("GET", f"{OTP_URL}/v1/totp/code/{OTP_KEY}", None, None)])
        self.assertEqual(self.fake.calls[-1][2], None)  # never as a bearer token, never in a body
        self.assertFalse([c for c in self.fake.calls if "woot.totp" in c[1]])  # no seed was ever read
        self.assertTrue(self.backend.get_meta("infisical:woot").has_otp)
        self.assertNotIn(OTP_TOKEN, json.dumps([c[1] for c in self.fake.calls]))  # the token travels in a header only

    def test_vault_wins_over_a_stored_seed(self):
        self.fake.secrets[f"{FOLDER}/woot.totp"] = SEED
        self.assertEqual(self.backend.resolve_otp("infisical:woot"), OTP_CODE)
        self.assertFalse([c for c in self.fake.calls if "woot.totp" in c[1]])
        del self.fake.secrets[f"{FOLDER}/woot.otp"]  # no vault key: the seed is minted locally again
        with patch.object(MODULE, "_now", return_value=float(RFC_T)):
            self.assertEqual(self.backend.resolve_otp("infisical:woot"), RFC_CODE)

    def test_vault_failures_carry_fixed_text(self):
        cases = ((401, "The OTP vault rejected the token."), (403, "The OTP vault denied access to this TOTP key."),
                 (404, "The OTP vault has no such TOTP key."), (500, "The OTP vault request failed."),
                 (302, "The OTP vault redirected the request; redirects are never followed."))
        for status, text in cases:
            with self.subTest(status=status):
                self.fake.otp_status = status
                with self.assertRaises(InfisicalBackendError) as ctx:
                    self.backend.resolve_otp("infisical:woot")
                self.assertEqual((str(ctx.exception), ctx.exception.status), (text, status))
                self.assertNotIn("canary", str(ctx.exception))
                self.assertIsNone(ctx.exception.__context__)
        self.fake.otp_status = 0
        self.envvars["OPENBAO_AGENT_TOKEN"] = "wrong"
        with self.assertRaises(InfisicalBackendError) as ctx:
            self.backend.resolve_otp("infisical:woot")
        self.assertEqual(str(ctx.exception), "The OTP vault rejected the token.")
        self.envvars["OPENBAO_AGENT_TOKEN"] = OTP_TOKEN
        self.fake.otp_payload = {"data": {"code": "abc"}}  # not a code: never typed into a form
        with self.assertRaises(InfisicalBackendError) as ctx:
            self.backend.resolve_otp("infisical:woot")
        self.assertEqual(str(ctx.exception), "The OTP vault returned an unexpected response.")
        with patch.object(MODULE, "_OPENER", RaisingOpenerFor(self.fake, urllib.error.URLError("canary-bao"), OTP_URL + "/")):
            with self.assertRaises(InfisicalBackendError) as ctx:
                self.backend.resolve_otp("infisical:woot")
        self.assertEqual(str(ctx.exception), "The OTP vault is unreachable.")

    def test_vault_transport_and_configuration_are_guards(self):
        for url in ("http://192.168.20.136:8200", "ftp://bao.example.test"):
            with self.subTest(url=url):
                self.config_section["otp_vault_url"] = url
                with self.assertRaises(InfisicalBackendError) as ctx:
                    self.backend.resolve_otp("infisical:woot")
                self.assertEqual(str(ctx.exception),
                                 "The OTP vault URL must be https or loopback http; the token is never sent over plain http.")
        self.assertEqual(self._otp_calls(), [])  # refused before any request
        self.config_section["otp_vault_url"] = "http://127.0.0.1:8200"  # loopback http passes the transport guard
        with self.assertRaises(InfisicalBackendError) as ctx:  # the fake knows only https://bao.example.test
            self.backend.resolve_otp("infisical:woot")
        self.assertEqual(str(ctx.exception), "The OTP vault rejected the token.")
        self.assertTrue(self.fake.calls[-1][1].startswith("http://127.0.0.1:8200/v1/totp/code/"))
        del self.config_section["otp_vault_url"]
        self.envvars.pop("OPENBAO_AGENT_TOKEN")
        with self.assertRaises(InfisicalBackendError) as ctx:
            self.backend.resolve_otp("infisical:woot")
        self.assertEqual(str(ctx.exception), MODULE._OTP_NOT_CONFIGURED)

    def test_key_name_is_validated_and_blank_falls_back(self):
        for bad in ("keys/amazon-woot", "../x", "totp/code/x", ""):
            self.fake.secrets[f"{FOLDER}/woot.otp"] = bad
            if bad == "":
                self.assertIsNone(self.backend.resolve_otp("infisical:woot"))  # blank: no vault key, no seed -> ask
                continue
            with self.subTest(key=bad), self.assertRaises(InfisicalBackendError) as ctx:
                self.backend.resolve_otp("infisical:woot")
            self.assertEqual(str(ctx.exception), "Infisical login has an invalid OTP vault key name.")
        self.assertEqual(self._otp_calls(), [])

    def test_fill_context_freezes_the_vault_settings_too(self):
        with self.backend.fill_context():
            self.config_section["otp_vault_url"] = "https://other-bao.example.test"
            self.assertEqual(self.backend._config()["otp_url"], OTP_URL)
        self.assertEqual(self.backend._config()["otp_url"], "https://other-bao.example.test")


class StaticTokenCase(WiredCase):
    """``INFISICAL_TOKEN`` bypass: no login, no renewal, exactly one request per password fill."""
    ENVVARS = {"INFISICAL_TOKEN": STATIC_TOKEN}

    def test_static_token_single_request(self):
        self.assertEqual(self.backend.resolve_password("infisical:github"), GITHUB_PASSWORD)
        self.assertEqual(len(self.fake.calls), 1)
        method, url, auth, body = self.fake.calls[0]
        self.assertEqual((method, auth, body), ("GET", f"Bearer {STATIC_TOKEN}", None))
        self.assertEqual(url, f"{URL}/api/v4/secrets/github.password?"
                                   f"projectId={PROJECT}&environment={ENVIRONMENT}&secretPath=%2Fbrowser-logins"
                                   "&includeImports=false")
        self.backend._token_expires_at = time.monotonic() + 10
        self.assertEqual(self.backend.resolve_password("infisical:bank"), BANK_PASSWORD)
        self.assertEqual((self.fake.logins, self.fake.renews), (0, 0))


class RegistrationCase(unittest.TestCase):
    """``static_name``, ``register(ctx)``, the real ``PluginContext`` seam and the manifest."""

    def test_static_name_accepts_the_backend(self):
        try:
            from agent import vault_backend_registry as registry
        except ImportError:  # pragma: no cover
            self.skipTest("agent.vault_backend_registry unavailable")
        backend = InfisicalLoginBackend()
        self.assertEqual(registry.static_name(backend), "infisical")
        for attr in ("name", "prefix", "display_name"):
            self.assertIs(type(getattr(InfisicalLoginBackend, attr)), str)

    def test_register_uses_the_seam_when_present(self):
        class Ctx:
            def __init__(self):
                self.registered = []

            def register_login_backend(self, backend):
                self.registered.append(backend)

        ctx = Ctx()
        PLUGIN.register(ctx)
        self.assertEqual([type(b) for b in ctx.registered], [InfisicalLoginBackend])

        class OldCtx:  # an older core without the seam: nothing happens, nothing raises
            pass

        PLUGIN.register(OldCtx())

    def test_real_plugin_context_wraps_the_backend(self):
        try:
            from agent import vault_backend_registry as registry
            from agent.vault_backends.plugin import PluginLoginBackend
            from hermes_cli.plugins import PluginContext, PluginManager
            from hermes_cli.plugins_manifest import PluginManifest, parse_manifest_file
            from hermes_constants import hermes_home_key
        except ImportError:  # pragma: no cover
            self.skipTest("hermes_cli plugin manager unavailable")
        manifest = parse_manifest_file(PLUGIN_DIR / "plugin.yaml", PLUGIN_DIR, "user", "")
        self.assertEqual((manifest.name, manifest.provides_tools, manifest.provides_hooks), ("infisical-logins", [], []))
        self.assertTrue(manifest.license and manifest.homepage and manifest.version and manifest.description)
        fake = FakeInfisical(SECRETS)
        envvars = {"INFISICAL_TOKEN": STATIC_TOKEN, "INFISICAL_URL": URL, "INFISICAL_PROJECT_ID": PROJECT,
                   "INFISICAL_ENV": ENVIRONMENT}
        # Registered in the profile scope ``enabled_plugin_backends`` reads (the process's default home);
        # the manager only keys its in-memory ledger on it, nothing is written there.
        with patch.object(MODULE, "_OPENER", fake), \
                patch("hermes_cli.config.load_config_readonly",
                      lambda: {"vault": {"infisical": {"enabled": True, "folder": "browser-logins"}}}), \
                patch("agent.secret_scope.get_secret_str", lambda name, default="": envvars.get(name, default)), \
                patch.dict(registry._providers, clear=True), \
                patch.dict(registry._scoped_providers, clear=True):
            ctx = PluginContext(PluginManifest(name="infisical-logins", source="bundled"),
                                PluginManager(scope_key=hermes_home_key(None)))
            self.assertIsNotNone(ctx.register_login_backend(InfisicalLoginBackend()))
            self.assertEqual(registry.enabled_plugin_backends({}), [])  # off until vault.infisical.enabled is true
            wrapped = registry.enabled_plugin_backends({"infisical": {"enabled": True}})
            self.assertEqual([type(b) for b in wrapped], [PluginLoginBackend])
            backend = wrapped[0]
            self.assertEqual((backend.name, backend.prefix), ("infisical", "infisical:"))
            items = backend.list_items()
            self.assertEqual(sorted(m.id for m in items), ["infisical:bank", "infisical:github"])
            self.assertTrue(all(type(m) is VaultItemMeta for m in items))
            self.assertEqual(backend.get_meta("infisical:github").identifier, "alice")
            self.assertEqual(backend.resolve_password("infisical:github"), GITHUB_PASSWORD)
            with self.assertRaisesRegex(RuntimeError, "^Handle is outside the infisical login backend's namespace\\.$"):
                backend.resolve_password("op:github")  # core never hands another namespace to the plugin
            self.assertEqual(backend.resolve_otp("infisical:github"), None)
            fake.status, fake.body = 500, "canary"
            with self.assertRaisesRegex(RuntimeError, "^The infisical login backend failed\\.$") as ctx_err:
                backend.resolve_password("infisical:github")
            self.assertNotIn("canary", str(ctx_err.exception))
            self.assertIsNone(ctx_err.exception.__context__)


if __name__ == "__main__":
    unittest.main()
