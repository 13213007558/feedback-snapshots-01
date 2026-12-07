from anyio import RolloverRejected, SpooledTemporaryFile, run


async def allow_disk_rollover() -> bool:
    # Replace this with the policy that decides whether the buffered contents may be
    # moved to the currently configured (and approved) temporary file medium.
    return False


async def main() -> None:
    async with SpooledTemporaryFile(
        max_size=1024, rollover_guard=allow_disk_rollover
    ) as f:
        await f.write(b"protected material")
        try:
            await f.rollover()
        except RolloverRejected:
            # The rollover was refused; the contents remain in memory and the file is
            # still fully readable and writable.
            await f.seek(0)
            print(await f.read())


run(main)
