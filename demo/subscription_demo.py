"""A small in-memory demonstration of subscription permissions.

Run from the repository root::

    PYTHONPATH=src python demo/subscription_demo.py

Two handlers share one subscriber queue.  ``archive`` is internal and
retains the original record.  ``partner`` is an external handler that may
only receive the ``delivery`` channel.  An ordinary alert is sent before
the partner's permission changes and one after.  The output is built from
what the actual handlers received and from the queue results, not from the
policy object alone.
"""

import logbook

from logbook.queues import MemoryHandler, MemorySubscriber, SubscriptionSettings


def send(publisher, channel, message):
    logger = logbook.Logger(channel)
    with publisher:
        logger.info(message)


def consume(subscriber):
    """Take every queued record off the queue and report what happened."""
    results = []
    while subscriber.pending:
        subscriber.dispatch_once(0)
        results.append(subscriber.last_result)
    return results


def describe(result):
    return (
        f"{result.record.channel}: status={result.status} "
        f"delivered_to={[type(h).__name__ for h in result.delivered_to]} "
        f"denied={[type(h).__name__ for h in result.denied]}"
    )


def main():
    archive = logbook.TestHandler()
    partner = logbook.TestHandler()

    settings = SubscriptionSettings()
    settings.allow(archive, "*", retain=True)
    settings.allow(partner, "delivery")

    subscriber = MemorySubscriber(settings)
    publisher = MemoryHandler(subscriber)

    send(publisher, "delivery", "delivery before change")
    send(publisher, "internal", "ordinary alert before change")
    before = consume(subscriber)

    print("before change")
    print("  partner received:", [r.message for r in partner.records])
    print("  archive received:", [r.message for r in archive.records])
    for result in before:
        print("  queue result:", describe(result))

    # Revoke the partner's delivery permission.  Records sent afterwards
    # are still accepted by the queue; the policy is applied on dequeue.
    settings.revoke(partner, "delivery")

    send(publisher, "delivery", "delivery after change")
    send(publisher, "internal", "ordinary alert after change")
    after = consume(subscriber)

    print("after change")
    print("  partner received:", [r.message for r in partner.records])
    print("  archive received:", [r.message for r in archive.records])
    for result in after:
        print("  queue result:", describe(result))

    partner_has_only_delivery = all(r.channel == "delivery" for r in partner.records)
    archive_has_everything = [r.message for r in archive.records] == [
        "delivery before change",
        "ordinary alert before change",
        "delivery after change",
        "ordinary alert after change",
    ]
    print("partner only received delivery:", partner_has_only_delivery)
    print("archive retained every record:", archive_has_everything)


if __name__ == "__main__":
    main()
