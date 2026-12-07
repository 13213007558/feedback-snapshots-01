from anyio import TaskGroupDiagnostics, TaskOutcome, create_task_group, sleep_forever


class OriginalFailure(Exception):
    pass


class CleanupFailure(Exception):
    pass


async def raise_original_failure() -> None:
    raise OriginalFailure("raised while running normally")


async def raise_cleanup_failure() -> None:
    try:
        await sleep_forever()
    finally:
        raise CleanupFailure("raised while reacting to cancellation")


async def main() -> None:
    diagnostics = TaskGroupDiagnostics()
    try:
        async with create_task_group(diagnostics) as tg:
            tg.start_soon(raise_original_failure)
            tg.start_soon(raise_cleanup_failure)
    except BaseExceptionGroup:
        pass

    for record in diagnostics.records:
        print(record.handle.name, record.outcome, record.failure_phase)
