"""Infisical project as a browser-vault login source (handles ``infisical:<item>``).

One Infisical folder (default ``/browser-logins``) holds a team's website logins as flat keys, one
login per item name (``[A-Za-z0-9_-]+``), fields separated by a dot — Infisical blocks ``/`` in key
names (https://github.com/Infisical/infisical/issues/5598)::

    <item>.username   sign-in identifier (metadata in Hermes, never a secret)
    <item>.password   filled server-side; fetched by key once per fill
    <item>.otp        optional: name of a key in an OpenBao/Vault TOTP engine -> the current code is
                     read from ``<otp_vault_url>/v1/totp/code/<name>``; the seed never leaves the vault
    <item>.totp       optional fallback when there is no OTP vault: base32 seed or otpauth:// URI
    <item>.origins    comma-separated exact origins the login may be filled on

Each Hermes host authenticates with its own Machine Identity (Universal Auth: client id/secret
-> short-lived access token, renewed near expiry) or with a static ``INFISICAL_TOKEN``. Tokens
live in this process's memory only. ``needs_unlock`` stays False: nothing is ever prompted.
The OTP vault is reached with the scoped agent token in ``OPENBAO_AGENT_TOKEN`` (configurable) at
``BAO_ADDR`` / ``vault.infisical.otp_vault_url``; only ``totp/code/<name>`` is ever requested.

Listing reads key *names* only (``viewSecretValue=false``) plus each item's ``username``,
``origins`` and ``otp`` values, never a password or a seed. Every exception carries fixed text: an
Infisical or OTP-vault response body, a secret value, a code or a token never reaches a message, a
log line or an exception chain.

HTTP is stdlib ``urllib`` only, proxies disabled, redirects never followed. Endpoints, checked against
the Infisical API reference (2026-12): ``POST /api/v1/auth/universal-auth/login`` and
``POST /api/v1/auth/token/renew`` (``{accessToken, expiresIn}`` seconds), ``GET /api/v4/secrets`` and
``GET /api/v4/secrets/{secretName}`` with ``projectId``, ``environment`` (slug) and ``secretPath``.
OTP: Vault-style ``GET /v1/totp/code/<name>`` with ``X-Vault-Token``.
"""

from __future__ import annotations

import http.client
import json
import logging
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from contextlib import contextmanager
from typing import Optional

from agent.vault_backends.base import LoginBackend
from agent.vault_store import VaultItemMeta, normalize_origin

try:
    from agent.vault_store import normalize_otp_secret, totp_now as _core_totp_now
except ImportError:  # older cores: the stdlib RFC 6238 fallback below covers bare base32 seeds
    normalize_otp_secret = _core_totp_now = None

__all__ = ["InfisicalBackendError", "InfisicalLoginBackend"]

logger = logging.getLogger(__name__)

_TIMEOUT = 30.0
_RENEW_MARGIN = 60.0      # renew this many seconds before ``expiresIn`` runs out
_SEPARATOR = "."         # between an item name and its field: ``<item>.password``
_ITEM_NAME = re.compile(r"[A-Za-z0-9_-]+")  # no separator, no path: one handle, one key prefix
_DEFAULT_FOLDER = "/browser-logins"
_FIELDS = ("username", "password", "totp", "otp", "origins")
_DEFAULT_CLIENT_ID_ENV = "INFISICAL_CLIENT_ID"
_DEFAULT_CLIENT_SECRET_ENV = "INFISICAL_CLIENT_SECRET"
_DEFAULT_OTP_TOKEN_ENV = "OPENBAO_AGENT_TOKEN"
_OTP_KEY_NAME = re.compile(r"[A-Za-z0-9._-]+")  # a TOTP key name, never a path: no "keys/", no "../"
_OTP_CODE = re.compile(r"[0-9]{6,8}")
_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}

_UNREACHABLE = "Infisical is unreachable."
_UNEXPECTED = "Infisical returned an unexpected response."
_REDIRECTED = "Infisical redirected the request; redirects are never followed."
_NOT_CONFIGURED = ("Infisical is not configured: set vault.infisical.url, project_id and environment "
                   "(or INFISICAL_URL, INFISICAL_PROJECT_ID, INFISICAL_ENV).")
_NO_CREDENTIALS = ("Infisical credentials are missing: set the client id/secret env vars "
                   "(INFISICAL_CLIENT_ID / INFISICAL_CLIENT_SECRET) or INFISICAL_TOKEN.")
_BAD_FOLDER = "Infisical folder is invalid."
_REJECTED = "Infisical rejected the credentials."
_DENIED = "Infisical denied access to the project, environment or folder."
_NOT_FOUND = "Infisical secret not found."
_FAILED = "Infisical request failed."
_NOT_A_HANDLE = "Not an Infisical login handle."
_EMPTY_PASSWORD = "Infisical login has an empty password."
_BAD_SEED = "Infisical login has an invalid authenticator key."
_OTP_NOT_CONFIGURED = ("The OTP vault is not configured: set vault.infisical.otp_vault_url (or BAO_ADDR) "
                       "and the scoped token in OPENBAO_AGENT_TOKEN.")
_OTP_INSECURE = "The OTP vault URL must be https or loopback http; the token is never sent over plain http."
_OTP_BAD_KEY = "Infisical login has an invalid OTP vault key name."
_OTP_REJECTED = "The OTP vault rejected the token."
_OTP_DENIED = "The OTP vault denied access to this TOTP key."
_OTP_KEY_NOT_FOUND = "The OTP vault has no such TOTP key."
_OTP_FAILED = "The OTP vault request failed."
_OTP_UNEXPECTED = "The OTP vault returned an unexpected response."
_OTP_UNREACHABLE = "The OTP vault is unreachable."
_OTP_REDIRECTED = "The OTP vault redirected the request; redirects are never followed."

_now = time.time


class InfisicalBackendError(RuntimeError):
    """Fixed-text failure (``status``: HTTP status, 0 when none). Never a body, a value or a token."""

    def __init__(self, message: str, status: int = 0):
        super().__init__(message)
        self.status = status


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would forward the bearer token or a login body to another host: never follow one."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)  # no proxy env


def _status_text(status: int) -> str:
    if 300 <= status < 400:
        return _REDIRECTED
    return {401: _REJECTED, 403: _DENIED, 404: _NOT_FOUND}.get(status, _FAILED)


def _otp_status_text(status: int) -> str:
    if 300 <= status < 400:
        return _OTP_REDIRECTED
    return {401: _OTP_REJECTED, 403: _OTP_DENIED, 404: _OTP_KEY_NOT_FOUND}.get(status, _OTP_FAILED)


def _folder(value: str) -> str:
    """Infisical ``secretPath`` form: ``/`` or ``/<a>/<b>``, never a trailing slash; no ``..``."""
    parts = [part for part in value.split("/") if part and part != "."]
    if ".." in parts:
        raise InfisicalBackendError(_BAD_FOLDER)
    return "/" + "/".join(parts)


def _item_name(key: str) -> Optional[tuple[str, str]]:
    """``(item, field)`` for a key of the layout, else ``None``. The item part is a whole name: a key
    with two separators (``a.b.password``) is not an item, so no handle can ever be a prefix of another."""
    if _SEPARATOR not in key:
        return None
    item, field = key.rsplit(_SEPARATOR, 1)
    return (item, field) if _ITEM_NAME.fullmatch(item) and field in _FIELDS else None


def _key(item: str, field: str) -> str:
    return f"{item}{_SEPARATOR}{field}"


def _totp_stdlib(seed: str, at: float) -> str:
    """RFC 6238 for a bare base32 seed (6 digits, 30 s, SHA-1); only used without the core helper."""
    import base64
    import hashlib
    import hmac
    import struct

    seed = seed.strip().upper()
    key = base64.b32decode(seed + "=" * (-len(seed) % 8), casefold=True)
    digest = hmac.new(key, struct.pack(">Q", int(at // 30)), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    return str((struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 10 ** 6).zfill(6)


def _totp(seed: str, at: float) -> str:
    """Current code for a stored seed (raw base32 or ``otpauth://``); fixed text when unusable.
    A blank seed is refused first: the helpers would mint a meaningless code for it."""
    if not (seed or "").strip():
        raise InfisicalBackendError(_BAD_SEED)
    try:
        code = (_core_totp_now(normalize_otp_secret(seed), at=at) if _core_totp_now is not None
                else _totp_stdlib(seed, at))
    except Exception:  # the seed is unusable; its text must not reach the message
        code = None
    if not code:
        raise InfisicalBackendError(_BAD_SEED)
    return code


class InfisicalLoginBackend(LoginBackend):
    name = "infisical"
    prefix = "infisical:"
    display_name = "Infisical"
    needs_unlock = False

    def __init__(self):
        # No I/O and no config read: Hermes constructs the backend before the active profile is known.
        self._lock = threading.Lock()
        self._token = ""            # access token minted for ``_token_key``; memory only
        self._token_key: tuple = ()  # (base url, client id) the token belongs to
        self._token_expires_at = 0.0  # time.monotonic() deadline
        self._frozen = threading.local()  # per-thread config snapshot held for the length of one fill

    # -- config and auth ---------------------------------------------------------

    def _config(self) -> dict:
        """Active-profile ``vault.infisical`` over the per-host env; read per call, never cached —
        except inside ``fill_context``, where every call returns the snapshot taken at its entry."""
        frozen = getattr(self._frozen, "cfg", None)
        if frozen is not None:
            return frozen
        from agent.secret_scope import get_secret_str
        from hermes_cli.config import load_config_readonly

        vault = load_config_readonly().get("vault")
        section = vault.get("infisical") if isinstance(vault, dict) else None
        cfg = section if isinstance(section, dict) else {}

        def env(name: str) -> str:
            return str(get_secret_str(name, "") or "").strip()

        client_id_env = str(cfg.get("client_id_env") or _DEFAULT_CLIENT_ID_ENV)
        client_secret_env = str(cfg.get("client_secret_env") or _DEFAULT_CLIENT_SECRET_ENV)
        otp_token_env = str(cfg.get("otp_vault_token_env") or _DEFAULT_OTP_TOKEN_ENV)
        out = {
            "url": str(cfg.get("url") or env("INFISICAL_URL")).rstrip("/"),
            "project_id": str(cfg.get("project_id") or env("INFISICAL_PROJECT_ID")),
            "environment": str(cfg.get("environment") or env("INFISICAL_ENV")),
            "folder": _folder(str(cfg.get("folder") or _DEFAULT_FOLDER)),
            "client_id": env(client_id_env),
            "client_secret": env(client_secret_env),
            "token": env("INFISICAL_TOKEN"),
            # OTP vault (OpenBao/Vault TOTP engine): only consulted for items with an ``otp`` field
            "otp_url": str(cfg.get("otp_vault_url") or env("BAO_ADDR") or env("OPENBAO_ADDR")).rstrip("/"),
            "otp_token": env(otp_token_env),
        }
        if not (out["url"] and out["project_id"] and out["environment"]):
            raise InfisicalBackendError(_NOT_CONFIGURED)
        if not out["token"] and not (out["client_id"] and out["client_secret"]):
            raise InfisicalBackendError(_NO_CREDENTIALS)
        return out

    @contextmanager
    def fill_context(self):
        """One fill reads one configuration snapshot: a profile switch or edit between the origin
        check and the secret read cannot pair an item's metadata with another folder's secret."""
        self._frozen.cfg = self._config()
        try:
            yield
        finally:
            self._frozen.cfg = None

    def _store_token(self, key: tuple, payload: dict) -> None:
        token, expires = payload.get("accessToken"), payload.get("expiresIn")
        if (not isinstance(token, str) or not token or isinstance(expires, bool)
                or not isinstance(expires, (int, float)) or expires <= 0):
            raise InfisicalBackendError(_UNEXPECTED)
        self._token, self._token_key = token, key
        self._token_expires_at = time.monotonic() + float(expires)

    def _access_token(self, cfg: dict) -> str:
        """The static token, or a Universal Auth access token renewed near expiry (memory only)."""
        if cfg["token"]:
            return cfg["token"]
        key = (cfg["url"], cfg["client_id"])
        with self._lock:
            if self._token_key != key:
                self._token = ""  # minted for another host or identity: never sent to this one
            if self._token and time.monotonic() < self._token_expires_at - _RENEW_MARGIN:
                return self._token
            if self._token:
                try:
                    self._store_token(key, self._request(
                        "POST", "/api/v1/auth/token/renew", base_url=cfg["url"],
                        body={"accessToken": self._token}))
                    return self._token
                except InfisicalBackendError:
                    logger.debug("infisical: token renewal refused; logging in again")
            self._store_token(key, self._request(
                "POST", "/api/v1/auth/universal-auth/login", base_url=cfg["url"],
                body={"clientId": cfg["client_id"], "clientSecret": cfg["client_secret"]}))
            return self._token

    # -- HTTP ----------------------------------------------------------------------

    def _request(self, method: str, path: str, *, base_url: str, query=None, body=None,
                 token=None, headers=None, status_text=None, unexpected=_UNEXPECTED,
                 unreachable=_UNREACHABLE) -> dict:
        """One JSON call. Errors are fixed text, raised outside the ``except``: no body, no chain."""
        status_text = status_text or _status_text
        url = base_url + path
        if query:
            url += "?" + urllib.parse.urlencode(query)
        headers = dict(headers or {})
        headers["Accept"] = "application/json"
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if token:
            headers["Authorization"] = f"Bearer {token}"
        error: Optional[InfisicalBackendError] = None
        raw = b""
        try:
            request = urllib.request.Request(url, data=data, method=method, headers=headers)
            with _OPENER.open(request, timeout=_TIMEOUT) as response:
                raw = response.read()
        except urllib.error.HTTPError as exc:
            error = InfisicalBackendError(status_text(exc.code), exc.code)
        except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError):
            error = InfisicalBackendError(unreachable)
        if error is not None:
            raise error
        try:
            payload = json.loads(raw)
        except ValueError:
            payload = None
        if not isinstance(payload, dict):
            raise InfisicalBackendError(unexpected)
        return payload

    def _items(self, cfg: dict, token: str) -> dict[str, set[str]]:
        """Item name -> field names present, from key names only (``viewSecretValue=false``)."""
        payload = self._request("GET", "/api/v4/secrets", base_url=cfg["url"], token=token, query={
            "projectId": cfg["project_id"], "environment": cfg["environment"], "secretPath": cfg["folder"],
            "viewSecretValue": "false", "includeImports": "false"})
        secrets = payload.get("secrets")
        if not isinstance(secrets, list):
            raise InfisicalBackendError(_UNEXPECTED)
        items: dict[str, set[str]] = {}
        for entry in secrets:
            key = entry.get("secretKey") if isinstance(entry, dict) else None
            parsed = _item_name(key) if isinstance(key, str) else None
            if parsed is not None:
                items.setdefault(parsed[0], set()).add(parsed[1])
        return items

    def _value(self, cfg: dict, token: str, key: str, *, missing_ok: bool = False) -> Optional[str]:
        """One secret's value by key name; a 404 is ``None`` when ``missing_ok``, else an error."""
        try:
            payload = self._request(
                "GET", f"/api/v4/secrets/{urllib.parse.quote(key, safe='')}", base_url=cfg["url"], token=token,
                query={"projectId": cfg["project_id"], "environment": cfg["environment"],
                       "secretPath": cfg["folder"], "includeImports": "false"})
        except InfisicalBackendError as exc:
            if missing_ok and exc.status == 404:
                return None
            raise
        secret = payload.get("secret")
        value = secret.get("secretValue") if isinstance(secret, dict) else None
        if not isinstance(value, str):
            raise InfisicalBackendError(_UNEXPECTED)
        return value

    def _meta(self, cfg: dict, token: str, item: str, fields: set[str]) -> Optional[VaultItemMeta]:
        """One item's metadata from its field names: ``username`` and ``origins`` values only.
        ``None`` when the keys listed a moment ago are gone or the item can never match a page."""
        if "username" not in fields:
            return None
        raw_origins = self._value(cfg, token, _key(item, "origins"), missing_ok=True) if "origins" in fields else None
        origins: list[str] = []
        for part in (raw_origins or "").split(","):
            try:
                origin = normalize_origin(part)
            except Exception:
                continue
            if origin not in origins:
                origins.append(origin)
        if not origins:
            return None  # no page origin can ever match: not fillable
        username = (self._value(cfg, token, _key(item, "username"), missing_ok=True) or "").strip()
        return VaultItemMeta(
            id=f"{self.prefix}{item}", kind="login", label=item, origin=origins[0], created_at="",
            identifier_type="username" if username else None, identifier=username or None,
            has_otp=("otp" in fields or "totp" in fields), allowed_origins=tuple(origins))

    # -- LoginBackend contract -----------------------------------------------------

    def list_items(self) -> list[VaultItemMeta]:
        cfg = self._config()
        token = self._access_token(cfg)
        out: list[VaultItemMeta] = []
        for item, fields in sorted(self._items(cfg, token).items()):
            meta = self._meta(cfg, token, item, fields)
            if meta is not None:
                out.append(meta)
        return out

    def get_meta(self, handle: str) -> Optional[VaultItemMeta]:
        """One item, read alone: one key listing plus its ``username`` and ``origins`` — never the folder.
        ``None`` for a handle outside the namespace or not shaped like an item."""
        item = handle[len(self.prefix):] if isinstance(handle, str) and handle.startswith(self.prefix) else ""
        if not _ITEM_NAME.fullmatch(item):
            return None
        cfg = self._config()
        token = self._access_token(cfg)
        fields = self._items(cfg, token).get(item)
        return None if fields is None else self._meta(cfg, token, item, fields)

    def _item(self, handle: str) -> str:
        item = handle[len(self.prefix):] if isinstance(handle, str) and handle.startswith(self.prefix) else ""
        if not _ITEM_NAME.fullmatch(item):
            raise InfisicalBackendError(_NOT_A_HANDLE)
        return item

    def resolve_password(self, handle: str) -> str:
        item = self._item(handle)
        cfg = self._config()
        password = self._value(cfg, self._access_token(cfg), _key(item, "password"))
        if not password:
            raise InfisicalBackendError(_EMPTY_PASSWORD)
        return password

    def _otp_code(self, cfg: dict, key_name: str) -> str:
        """The current one-time code for an OpenBao/Vault TOTP key: ``GET /v1/totp/code/<name>`` with the
        scoped agent token. The seed stays in the vault; only a 6-8 digit code comes back."""
        if not _OTP_KEY_NAME.fullmatch(key_name):
            raise InfisicalBackendError(_OTP_BAD_KEY)
        url = cfg["otp_url"]
        if not url or not cfg["otp_token"]:
            raise InfisicalBackendError(_OTP_NOT_CONFIGURED)
        parsed = urllib.parse.urlsplit(url)
        if not (parsed.scheme == "https" or (parsed.scheme == "http" and parsed.hostname in _LOOPBACK_HOSTS)):
            raise InfisicalBackendError(_OTP_INSECURE)
        payload = self._request(
            "GET", "/v1/totp/code/" + urllib.parse.quote(key_name, safe=""), base_url=url,
            headers={"X-Vault-Token": cfg["otp_token"]},
            status_text=_otp_status_text, unexpected=_OTP_UNEXPECTED, unreachable=_OTP_UNREACHABLE)
        data = payload.get("data")
        code = data.get("code") if isinstance(data, dict) else None
        if not isinstance(code, str) or not _OTP_CODE.fullmatch(code):
            raise InfisicalBackendError(_OTP_UNEXPECTED)
        return code

    def resolve_otp(self, handle: str) -> Optional[str]:
        """Current code: from the OTP vault when the item names a TOTP key (``<item>.otp``), else minted
        from a stored seed (``<item>.totp``); ``None`` when the item has neither, so the user is asked."""
        item = self._item(handle)
        cfg = self._config()
        token = self._access_token(cfg)
        key_name = (self._value(cfg, token, _key(item, "otp"), missing_ok=True) or "").strip()
        if key_name:
            return self._otp_code(cfg, key_name)
        seed = self._value(cfg, token, _key(item, "totp"), missing_ok=True)
        return None if seed is None else _totp(seed, _now())
