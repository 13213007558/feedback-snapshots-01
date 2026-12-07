Added ``ManagedProcessLauncher``, ``ProcessApproval`` and
``ProcessApprovalRevoked`` for governed subprocess launches: an approval
freezes the effective working directory and the allowlisted inherited plus
overridden environment at preparation time, and both ``run_process`` and
``open_process`` start only from that approved copy, refusing revoked
approvals (including queued launches) before the backend call. The existing
``run_process`` and ``open_process`` entries keep full environment inheritance
when ``env`` is not given.
