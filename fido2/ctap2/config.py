# Copyright (c) 2020 Yubico AB
# All rights reserved.
#
#   Redistribution and use in source and binary forms, with or
#   without modification, are permitted provided that the following
#   conditions are met:
#
#    1. Redistributions of source code must retain the above copyright
#       notice, this list of conditions and the following disclaimer.
#    2. Redistributions in binary form must reproduce the above
#       copyright notice, this list of conditions and the following
#       disclaimer in the documentation and/or other materials provided
#       with the distribution.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
# "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
# LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
# FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
# COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
# INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
# BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
# LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
# CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
# LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN
# ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
# POSSIBILITY OF SUCH DAMAGE.

from __future__ import annotations

import logging
import struct
from dataclasses import dataclass
from enum import Enum, IntEnum, unique
from typing import Any, Callable

from .. import cbor
from ..ctap import CtapError
from .base import Ctap2, Info
from .pin import PinProtocol, _PinUv

logger = logging.getLogger(__name__)


class Config:
    """Implementation of the CTAP2.1 Authenticator Config API.

    :param ctap: An instance of a CTAP2 object.
    :param pin_uv_protocol: An instance of a PinUvAuthProtocol.
    :param pin_uv_token: A valid PIN/UV Auth Token for the current CTAP session.
    """

    @unique
    class CMD(IntEnum):
        ENABLE_ENTERPRISE_ATT = 0x01
        TOGGLE_ALWAYS_UV = 0x02
        SET_MIN_PIN_LENGTH = 0x03
        VENDOR_PROTOTYPE = 0xFF

    @unique
    class PARAM(IntEnum):
        NEW_MIN_PIN_LENGTH = 0x01
        MIN_PIN_LENGTH_RPIDS = 0x02
        FORCE_CHANGE_PIN = 0x03
        PIN_COMPLEXITY_POLICY = 0x04

    @unique
    class MigrationStatus(Enum):
        """Outcome of a verified alwaysUv migration attempt."""

        COMPLETED = "completed"
        ALREADY_SET = "already_set"
        REJECTED = "rejected"
        UNKNOWN = "unknown"
        DEVICE_CHANGED = "device_changed"

    @dataclass(frozen=True)
    class MigrationResult:
        """Verifiable outcome of a single alwaysUv migration attempt.

        :param status: The outcome of the attempt.
        :param info: The most recent GetInfo response the outcome was
            verified against, or None if no GetInfo response was received.
        """

        status: Config.MigrationStatus
        info: Info | None

    @staticmethod
    def is_supported(info: Info) -> bool:
        return info.options.get("authnrCfg") is True

    def __init__(
        self,
        ctap: Ctap2,
        pin_uv_protocol: PinProtocol | None = None,
        pin_uv_token: bytes | None = None,
    ):
        if not self.is_supported(ctap.info):
            raise ValueError("Authenticator does not support Config")

        self.ctap = ctap
        self.pin_uv = (
            _PinUv(pin_uv_protocol, pin_uv_token)
            if pin_uv_protocol and pin_uv_token
            else None
        )
        self._subcommands = self.ctap.info.authenticator_config_commands

    def _call(self, sub_cmd, params=None):
        if self._subcommands is not None and sub_cmd not in self._subcommands:
            raise ValueError(f"Config command {sub_cmd} not supported by Authenticator")

        if self.pin_uv:
            msg = b"\xff" * 32 + b"\x0d" + struct.pack("<B", sub_cmd)
            if params is not None:
                msg += cbor.encode(params)
            pin_uv_protocol = self.pin_uv.protocol.VERSION
            pin_uv_param = self.pin_uv.protocol.authenticate(self.pin_uv.token, msg)
        else:
            pin_uv_protocol = None
            pin_uv_param = None
        return self.ctap.config(sub_cmd, params, pin_uv_protocol, pin_uv_param)

    def enable_enterprise_attestation(self) -> None:
        """Enables Enterprise Attestation.

        If already enabled, this command is ignored.
        """
        self._call(Config.CMD.ENABLE_ENTERPRISE_ATT)

    def toggle_always_uv(self) -> None:
        """Toggle the alwaysUV setting.

        When true, the Authenticator always requires UV for credential assertion.

        Note that this command is a toggle: if confirmation of the outcome is
        lost, re-sending it would flip the setting back. Use
        :func:`set_always_uv` for a verified migration to a known state.
        """
        self._call(Config.CMD.TOGGLE_ALWAYS_UV)

    def _check_device(
        self,
        verify_device: Callable[[Ctap2], bool] | None,
        info: Info,
    ) -> Config.MigrationResult | None:
        """Verify the connected device, returning a result if it cannot be confirmed."""
        if verify_device is None:
            return None
        try:
            same_device = verify_device(self.ctap)
        except Exception:
            logger.debug("Device verification failed", exc_info=True)
            return Config.MigrationResult(Config.MigrationStatus.UNKNOWN, info)
        if not same_device:
            return Config.MigrationResult(Config.MigrationStatus.DEVICE_CHANGED, info)
        return None

    def set_always_uv(
        self,
        enabled: bool,
        verify_device: Callable[[Ctap2], bool] | None = None,
    ) -> Config.MigrationResult:
        """Migrate the alwaysUv setting to the requested state, with verification.

        The CTAP alwaysUv command is a toggle: re-sending it after a lost
        confirmation would flip the setting back. This method therefore never
        blindly re-sends the toggle. Instead it reads GetInfo to learn the
        current state before and after sending, and reports a verifiable
        result. It is safe to call again (on a re-established connection)
        until COMPLETED or ALREADY_SET is returned.

        :param enabled: The target state of the alwaysUv setting.
        :param verify_device: Optional callback receiving the Ctap2 instance,
            returning True only if the connected authenticator is the
            registered device the migration was started on (e.g. by asserting
            a locally enrolled credential). Errors raised by the callback are
            treated as an unverifiable connection.
        :return: A MigrationResult. COMPLETED or ALREADY_SET is only reported
            once the registered device has been re-read in the target state.
        """
        try:
            info = self.ctap.get_info()
        except Exception:
            logger.debug("GetInfo failed before migration", exc_info=True)
            return Config.MigrationResult(Config.MigrationStatus.UNKNOWN, None)

        result = self._check_device(verify_device, info)
        if result is not None:
            return result

        if info.options.get("alwaysUv", False) == enabled:
            return Config.MigrationResult(Config.MigrationStatus.ALREADY_SET, info)

        try:
            self._call(Config.CMD.TOGGLE_ALWAYS_UV)
        except CtapError:
            # The device explicitly refused the toggle.
            return Config.MigrationResult(Config.MigrationStatus.REJECTED, info)
        except Exception:
            # The outcome of the toggle is unknown; confirm by re-reading
            # GetInfo below instead of blindly re-sending the toggle.
            logger.debug("alwaysUv toggle outcome unknown, verifying", exc_info=True)

        try:
            info = self.ctap.get_info()
        except Exception:
            logger.debug("GetInfo failed after toggle", exc_info=True)
            return Config.MigrationResult(Config.MigrationStatus.UNKNOWN, None)

        result = self._check_device(verify_device, info)
        if result is not None:
            return result

        if info.options.get("alwaysUv", False) == enabled:
            return Config.MigrationResult(Config.MigrationStatus.COMPLETED, info)
        return Config.MigrationResult(Config.MigrationStatus.UNKNOWN, info)

    def set_min_pin_length(
        self,
        min_pin_length: int | None = None,
        rp_ids: list[str] | None = None,
        force_change_pin: bool = False,
        pin_complexity_policy: bool = False,
    ) -> None:
        """Set the minimum PIN length allowed when setting/changing the PIN.

        :param min_pin_length: The minimum PIN length the Authenticator should allow.
        :param rp_ids: A list of RP IDs which should be allowed to get the current
            minimum PIN length.
        :param force_change_pin: True if the Authenticator should enforce changing the
            PIN before the next use.
        :param pin_complexity_policy: True if the Authenticator should enforce an
            additional PIN complexity policy beyond minPINLength.
        """
        params: dict[int, Any] = {Config.PARAM.FORCE_CHANGE_PIN: force_change_pin}
        if min_pin_length is not None:
            params[Config.PARAM.NEW_MIN_PIN_LENGTH] = min_pin_length
        if rp_ids is not None:
            params[Config.PARAM.MIN_PIN_LENGTH_RPIDS] = rp_ids
        if pin_complexity_policy:
            if self.ctap.info.pin_complexity_policy is None:
                raise ValueError(
                    "Authenticator does not support setting PIN complexity policy"
                )
            params[Config.PARAM.PIN_COMPLEXITY_POLICY] = True
        self._call(Config.CMD.SET_MIN_PIN_LENGTH, params)
