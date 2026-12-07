"""Repeatable address and role plan for the X-Ray path acceptance check.

The AWS X-Ray Python SDK has two independent outbound paths:

1. Sampling control plane requests (``GetSamplingRules`` /
   ``GetSamplingTargets``).  ``ServiceConnector`` builds a botocore X-Ray
   client whose ``endpoint_url`` is the daemon's *TCP* address
   (``DaemonConfig.tcp_ip/tcp_port``); the daemon signs and proxies the
   call to the X-Ray service.
2. Trace segment/subsegment documents, sent by ``UDPEmitter`` as JSON
   datagrams to the daemon's *UDP* address
   (``DaemonConfig.udp_ip/udp_port``).

``AWS_XRAY_DAEMON_ADDRESS`` accepts the two-role notation
``tcp:<host>:<port> udp:<host>:<port>`` so the two receivers can be
adjusted independently.  This module encodes the fixed, repeatable
endpoint plan used by the release check and the ordered "change one end at
a time" stages.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Dict, List, Optional

DAEMON_ADDRESS_ENV = "AWS_XRAY_DAEMON_ADDRESS"
SDK_ENABLED_ENV = "AWS_XRAY_SDK_ENABLED"

ROLE_SAMPLING_CONTROL = "sampling-control"
ROLE_SEGMENT_EMISSION = "segment-emission"

# Receiver ids used as stable labels in every evidence record.
RCV_SAMPLING_OLD = "sampling-tcp-old"
RCV_SEGMENT_APPROVED = "segment-udp-approved"
RCV_SAMPLING_NEW = "sampling-tcp-new"
RCV_SEGMENT_NEW = "segment-udp-new"

DEFAULT_BIND_HOST = "127.0.0.1"
DEFAULT_OLD_TCP_PORT = 29100
DEFAULT_APPROVED_UDP_PORT = 29101
DEFAULT_NEW_TCP_PORT = 29200
DEFAULT_NEW_UDP_PORT = 29201


@dataclass(frozen=True)
class RoleEndpoint:
    """One receiving address with its X-Ray role."""

    receiver_id: str
    role: str
    transport: str  # "http-tcp" for the sampling control plane, "udp" for segments
    generation: str  # "old" (pre-change / approved baseline) or "new"
    host: str
    port: int

    @property
    def address(self) -> str:
        return f"{self.host}:{self.port}"

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}"

    @property
    def env_token(self) -> str:
        prefix = "tcp" if self.role == ROLE_SAMPLING_CONTROL else "udp"
        return f"{prefix}:{self.host}:{self.port}"


@dataclass(frozen=True)
class Stage:
    """One probe run with exactly one configuration delta."""

    stage_id: str
    title: str
    description: str
    env_address: str
    expected: Dict[str, RoleEndpoint]
    request_name: str
    changed_end: Optional[str]  # "sampling" | "segment" | None for baseline


def _port_from_env(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"Environment variable {name} must be an integer port, got {raw!r}") from exc
    if not 1 <= value <= 65535:
        raise ValueError(f"Environment variable {name} port out of range: {value}")
    return value


class AddressPlan:
    """The fixed four-receiver plan and the three ordered stages."""

    def __init__(self, host: Optional[str] = None):
        self.host = host or os.environ.get("XRAY_CHECK_BIND_HOST", DEFAULT_BIND_HOST)
        self.old_tcp_port = _port_from_env("XRAY_CHECK_OLD_TCP_PORT", DEFAULT_OLD_TCP_PORT)
        self.approved_udp_port = _port_from_env(
            "XRAY_CHECK_APPROVED_UDP_PORT", DEFAULT_APPROVED_UDP_PORT
        )
        self.new_tcp_port = _port_from_env("XRAY_CHECK_NEW_TCP_PORT", DEFAULT_NEW_TCP_PORT)
        self.new_udp_port = _port_from_env("XRAY_CHECK_NEW_UDP_PORT", DEFAULT_NEW_UDP_PORT)

        self.sampling_old = RoleEndpoint(
            RCV_SAMPLING_OLD,
            ROLE_SAMPLING_CONTROL,
            "http-tcp",
            "old",
            self.host,
            self.old_tcp_port,
        )
        self.segment_approved = RoleEndpoint(
            RCV_SEGMENT_APPROVED,
            ROLE_SEGMENT_EMISSION,
            "udp",
            "old",
            self.host,
            self.approved_udp_port,
        )
        self.sampling_new = RoleEndpoint(
            RCV_SAMPLING_NEW,
            ROLE_SAMPLING_CONTROL,
            "http-tcp",
            "new",
            self.host,
            self.new_tcp_port,
        )
        self.segment_new = RoleEndpoint(
            RCV_SEGMENT_NEW,
            ROLE_SEGMENT_EMISSION,
            "udp",
            "new",
            self.host,
            self.new_udp_port,
        )

        self.receivers: Dict[str, RoleEndpoint] = {
            ep.receiver_id: ep
            for ep in (
                self.sampling_old,
                self.segment_approved,
                self.sampling_new,
                self.segment_new,
            )
        }

        old_env = self._env_string(self.sampling_old, self.segment_approved)
        sampling_changed_env = self._env_string(self.sampling_new, self.segment_approved)
        both_new_env = self._env_string(self.sampling_new, self.segment_new)

        self.stages: List[Stage] = [
            Stage(
                stage_id="01-old-sampler-baseline",
                title="旧采样器基线：变更前获准的双端地址",
                description=(
                    "用变更前的获准配置启动一个全新 SDK 进程：采样请求指向旧 TCP 接收端，"
                    "追踪片段指向获准的 UDP 接收端。替身记录旧采样器实际使用过的地址。"
                ),
                env_address=old_env,
                expected={
                    ROLE_SAMPLING_CONTROL: self.sampling_old,
                    ROLE_SEGMENT_EMISSION: self.segment_approved,
                },
                request_name="release-old-sampler",
                changed_end=None,
            ),
            Stage(
                stage_id="02-change-sampling-only",
                title="只改采样端：TCP 采样地址切换，UDP 片段端保持获准设置",
                description=(
                    "仅把 tcp 角色切到新采样接收端；udp 角色仍指向第一步的获准片段接收端，"
                    "验证采样变更期间片段端沿用获准设置。"
                ),
                env_address=sampling_changed_env,
                expected={
                    ROLE_SAMPLING_CONTROL: self.sampling_new,
                    ROLE_SEGMENT_EMISSION: self.segment_approved,
                },
                request_name="release-sampling-change",
                changed_end="sampling",
            ),
            Stage(
                stage_id="03-change-segment-only",
                title="只改片段端：UDP 片段地址切换，采样端保持新设置",
                description=(
                    "采样 TCP 地址保持第二步的新设置，仅把 udp 角色切到新片段接收端；"
                    "本阶段发出的请求即最终配置下的下一次新请求。"
                ),
                env_address=both_new_env,
                expected={
                    ROLE_SAMPLING_CONTROL: self.sampling_new,
                    ROLE_SEGMENT_EMISSION: self.segment_new,
                },
                request_name="release-next-request",
                changed_end="segment",
            ),
        ]

    @staticmethod
    def _env_string(sampling: RoleEndpoint, segment: RoleEndpoint) -> str:
        # Exact two-role notation consumed by DaemonConfig._parse_double_form.
        return f"{sampling.env_token} {segment.env_token}"

    def plan_dict(self) -> Dict[str, object]:
        return {
            "bind_host": self.host,
            "env_variable": DAEMON_ADDRESS_ENV,
            "receivers": {
                rid: {
                    "role": ep.role,
                    "transport": ep.transport,
                    "generation": ep.generation,
                    "address": ep.address,
                    "url": ep.url,
                    "env_token": ep.env_token,
                }
                for rid, ep in self.receivers.items()
            },
            "stages": [
                {
                    "stage_id": s.stage_id,
                    "title": s.title,
                    "env_address": s.env_address,
                    "changed_end": s.changed_end,
                    "request_name": s.request_name,
                    "expected": {
                        role: ep.receiver_id for role, ep in s.expected.items()
                    },
                }
                for s in self.stages
            ],
        }
