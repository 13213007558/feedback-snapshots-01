from __future__ import annotations

import anyio


async def consumer(
    ticket: anyio.HandoffTicket, accepted: anyio.Event, done: anyio.Event
) -> None:
    async with await ticket.accept() as handoff_file:
        accepted.set()
        print(await handoff_file.read())
        done.set()


async def main() -> None:
    accepted = anyio.Event()
    done = anyio.Event()
    async with anyio.create_task_group() as tg:
        async with anyio.HandoffTemporaryFile(suffix=".txt") as producer:
            await producer.write(b"handed off")
            await producer.flush()
            ticket = await producer.handoff()

            tg.start_soon(consumer, ticket, accepted, done)

            # Leave the producing context only after the consumer has accepted, so the
            # file is not taken back (which would revoke the ticket).
            await accepted.wait()

        # The ticket was accepted, so the file outlives the producing context and is
        # removed when the consumer's handle is closed.
        await done.wait()

    print("handoff finished")


anyio.run(main)
