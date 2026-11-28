from __future__ import annotations

from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    from virtualenv.config.cli.parser import VirtualEnvOptions


class OptionAuthorizationError(PermissionError):
    """A configured option requested an action that was not authorized for its source."""


class SourcePolicy:
    """Gate privileged options according to the source that supplied their values.

    Command-line values are explicit one-off approvals. Environment variables and configuration files only provide
    ordinary defaults, so when the policy is enabled they cannot enable a privileged action unless their source is
    explicitly approved as well.

    :param approved_sources: configuration sources allowed to enable privileged options

    """

    _TRUSTED_SOURCE: Final[str] = "cli"
    _PRIVILEGED_OPTIONS: Final[frozenset[str]] = frozenset(
        {
            "clear",
            "download",
            "reset_app_data",
            "symlink_app_data",
            "system_site",
        }
    )

    @classmethod
    def from_options(cls, options: VirtualEnvOptions) -> SourcePolicy | None:
        """Return the source policy stored on parsed options, or ``None`` for legacy calls."""
        policy = getattr(options, "_source_policy", None)
        return policy if isinstance(policy, cls) else None

    @classmethod
    def attach(cls, options: VirtualEnvOptions) -> None:
        """Attach the strict policy when the opt-in flag was resolved on the options."""
        if (
            getattr(options, "_source_policy", None) is None
            and getattr(options, "require_cli_privileged_options", False)
            and options.get_source("require_cli_privileged_options") == cls._TRUSTED_SOURCE
        ):
            options._source_policy = cls()  # ruff:ignore[private-member-access]

    def require_privileged(self, options: VirtualEnvOptions, key: str, action: str) -> None:
        """Check a registered privileged option before its controlled action runs."""
        if key in self._PRIVILEGED_OPTIONS:
            self.require(options, key, action)

    def __init__(self, approved_sources: frozenset[str] | None = None) -> None:
        self.approved_sources = frozenset({self._TRUSTED_SOURCE, *(approved_sources or frozenset())})

    def permits(self, options: VirtualEnvOptions, key: str) -> bool:
        """Return whether the source of an enabled option may perform its privileged action.

        Disabled options never need permission. An option that cannot be matched to a source is treated as a default,
        matching the parser's ordinary fallback behavior.

        :param options: the parsed options
        :param key: the option name that enables the action

        """
        if not getattr(options, key, False):
            return True
        return options.get_source(key) in self.approved_sources

    def require(self, options: VirtualEnvOptions, key: str, action: str) -> None:
        """Raise when an enabled option did not come from an approved source.

        :param options: the parsed options
        :param key: the option name that enables the action
        :param action: the user-facing name of the controlled action

        :raises OptionAuthorizationError: when the source cannot enable the action

        """
        if self.permits(options, key):
            return
        source = options.get_source(key) or "default"
        raise OptionAuthorizationError(
            f"{action} is not authorized for {key} = {getattr(options, key)!r} from {source}; pass the option on the "
            "command line to authorize it for this run"
        )


__all__ = [
    "OptionAuthorizationError",
    "SourcePolicy",
]
