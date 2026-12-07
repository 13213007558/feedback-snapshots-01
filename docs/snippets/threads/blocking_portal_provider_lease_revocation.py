from anyio.from_thread import BlockingPortalLease, BlockingPortalProvider


class AsyncReconciliationService:
    async def reconcile(self, operation: str) -> str:
        return f"reconciled {operation}"


class ReconciliationPlugin:
    def __init__(self, service: AsyncReconciliationService) -> None:
        self._service = service
        self._provider = BlockingPortalProvider()
        self._callback_lease: BlockingPortalLease | None = None

    def reconcile(self, operation: str) -> str:
        with self._provider as lease:
            # A normal callback may keep this reference after the borrow returns.
            self._callback_lease = lease
            return lease.call(self._service.reconcile, operation)

    def callback_after_return(self) -> None:
        assert self._callback_lease is not None
        try:
            self._callback_lease.call(self._service.reconcile, "late")
        except RuntimeError:
            # The returned lease is revoked, so the call never reaches the service.
            pass
        else:
            raise AssertionError("a revoked lease accepted a new submission")

    def reconcile_again(self, operation: str) -> str:
        # Re-borrowing yields a fresh lease with a new generation.
        return self.reconcile(operation)
