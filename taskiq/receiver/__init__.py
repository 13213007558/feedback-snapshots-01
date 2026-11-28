"""Package for message receiver."""

from taskiq.receiver.quota import SourceQuota, SourceQuotaGroup
from taskiq.receiver.receiver import Receiver

__all__ = ["Receiver", "SourceQuota", "SourceQuotaGroup"]
