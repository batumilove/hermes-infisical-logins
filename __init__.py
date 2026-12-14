"""Hermes plugin: logins kept in a shared Infisical project as a ``browser_vault`` login source.

``register(ctx)`` hands one :class:`~.infisical_backend.InfisicalLoginBackend` to Hermes through the
``ctx.register_login_backend`` seam (absent on older cores). Hermes then wraps it in its core-owned
``PluginLoginBackend``: the backend is off until ``vault.infisical.enabled: true``, only ever sees
handles in its own ``infisical:`` namespace, and its exceptions never reach the model. See README.md
and website/docs/developer-guide/browser-vault-plugin.md in Hermes Agent.
"""

__all__ = ["register"]


def register(ctx):
    if hasattr(ctx, "register_login_backend"):
        # Imported here, not at module import: the backend needs Hermes' vault modules, which exist only
        # inside a Hermes process (linters and test runners import this package on its own).
        from .infisical_backend import InfisicalLoginBackend

        ctx.register_login_backend(InfisicalLoginBackend())
