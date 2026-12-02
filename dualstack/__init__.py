"""Offline dual-stack (IPv4/IPv6) outer-address coverage analysis built on dpkt."""
from .analyzer import (
    DECIDED,
    REASON_DECIDED,
    REASON_NON_IP_OUTER,
    REASON_TRUNCATED_LINK_HEADER,
    REASON_TRUNCATED_NETWORK_HEADER,
    REASON_UNKNOWN_LINKTYPE,
    FrameVerdict,
    InterfaceReport,
    CaptureReport,
    classify_frame,
    analyze_records,
    analyze_capture,
)

__all__ = [
    'DECIDED',
    'REASON_DECIDED',
    'REASON_NON_IP_OUTER',
    'REASON_TRUNCATED_LINK_HEADER',
    'REASON_TRUNCATED_NETWORK_HEADER',
    'REASON_UNKNOWN_LINKTYPE',
    'FrameVerdict',
    'InterfaceReport',
    'CaptureReport',
    'classify_frame',
    'analyze_records',
    'analyze_capture',
]
