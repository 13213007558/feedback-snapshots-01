Added :class:`~anyio.HandoffTemporaryFile`, a temporary file that can be handed off to
an independent consumer through a one-shot ticket. The consumer receives a read-only
handle opened from the actual file descriptor (verified by device/inode identity, not by
path), and takes over closing and cleanup after accepting the handoff.
