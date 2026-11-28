"""
Acceptance tests for scalar DataChange filtering with an absolute deadband.

The filter baseline is the last value that successfully entered the
notification queue. Sampling, queue eviction, publishing, acknowledgement
and republishing must never move that baseline.
"""

import pytest

from asyncua import ua
from asyncua.server.address_space import AddressSpace, NodeManagementService
from asyncua.server.internal_subscription import InternalSubscription
from asyncua.server.subscription_service import SubscriptionService
from asyncua.server.uaprocessor import PublishRequestData

HANDLE_A = 101
HANDLE_B = 102


def _add_variable(aspace: AddressSpace, identifier: int, value: float) -> ua.NodeId:
    nodeid = ua.NodeId(identifier, 2)
    attrs = ua.VariableAttributes(Value=value, DataType=ua.NodeId(ua.ObjectIds.Double))
    item = ua.AddNodesItem(
        RequestedNewNodeId=nodeid,
        BrowseName=ua.QualifiedName(f"Variable{identifier}", 2),
        NodeClass=ua.NodeClass.Variable,
        NodeAttributes=attrs,
    )
    node_mgmt = NodeManagementService(aspace)
    failed = list(node_mgmt.try_add_nodes([item], check=False))
    assert not failed
    return nodeid


def _make_filter(deadband: float) -> ua.DataChangeFilter:
    return ua.DataChangeFilter(
        Trigger=ua.DataChangeTrigger.StatusValue,
        DeadbandType=ua.DeadbandType.Absolute,
        DeadbandValue=deadband,
    )


class InMemorySubscription:
    """Server-side subscription without any network, published on demand."""

    def __init__(self) -> None:
        self.aspace = AddressSpace()
        self.published: list[ua.PublishResult] = []
        self.requests: list[PublishRequestData] = []
        self.sub: InternalSubscription | None = None

    async def create(self) -> None:
        service = SubscriptionService(self.aspace)

        async def callback(result: ua.PublishResult, request: PublishRequestData | None = None) -> None:
            self.published.append(result)

        def request_callback(subscription_id: int) -> PublishRequestData | None:
            return self.requests.pop(0) if self.requests else None

        params = ua.CreateSubscriptionParameters(
            RequestedPublishingInterval=0,
            RequestedLifetimeCount=10000,
            RequestedMaxKeepAliveCount=3,
            PublishingEnabled=True,
        )
        result = await service.create_subscription(params, callback, ua.NodeId(1), request_callback)
        self.sub = service.subscriptions[result.SubscriptionId]

    async def add_monitored_item(
        self, nodeid: ua.NodeId, client_handle: int, deadband: float, queue_size: int, discard_oldest: bool
    ) -> int:
        assert self.sub is not None
        request = ua.MonitoredItemCreateRequest(
            ItemToMonitor=ua.ReadValueId(NodeId=nodeid, AttributeId=ua.AttributeIds.Value),
            MonitoringMode=ua.MonitoringMode.Reporting,
            RequestedParameters=ua.MonitoringParameters(
                ClientHandle=client_handle,
                Filter=_make_filter(deadband),
                QueueSize=queue_size,
                DiscardOldest=discard_oldest,
            ),
        )
        params = ua.CreateMonitoredItemsParameters(ItemsToCreate=[request])
        results = await self.sub.monitored_item_srv.create_monitored_items(params)
        assert results[0].StatusCode.is_good()
        return results[0].MonitoredItemId

    async def write(self, nodeid: ua.NodeId, value: float, status: int | None = None) -> None:
        dv = ua.DataValue(ua.Variant(value, ua.VariantType.Double))
        if status is not None:
            dv.StatusCode = ua.StatusCode(status)
        code = await self.aspace.write_attribute_value(nodeid, ua.AttributeIds.Value, dv)
        assert code.is_good()

    async def publish(self) -> ua.PublishResult:
        assert self.sub is not None
        self.requests.append(PublishRequestData())
        assert await self.sub.publish_results()
        return self.published[-1]

    def baseline(self, mid: int) -> ua.DataValue | None:
        assert self.sub is not None
        return self.sub.monitored_item_srv._monitored_items[mid].mvalue.get_last_enqueued_datavalue()

    def baseline_value(self, mid: int) -> float | None:
        dv = self.baseline(mid)
        if dv is None or dv.Value is None:
            return None
        return dv.Value.Value

    def queued_values(self, mid: int) -> list[float]:
        assert self.sub is not None
        return [item.Value.Value.Value for item in self.sub._triggered_datachanges.get(mid, [])]


def _datachanges_by_handle(message: ua.NotificationMessage) -> dict[int, list[ua.DataValue]]:
    changes: dict[int, list[ua.DataValue]] = {}
    for notif in message.NotificationData:
        assert isinstance(notif, ua.DataChangeNotification)
        for item in notif.MonitoredItems:
            changes.setdefault(item.ClientHandle, []).append(item.Value)
    return changes


def _is_good(dv: ua.DataValue) -> bool:
    return dv.StatusCode is None or dv.StatusCode.is_good()


@pytest.mark.asyncio
async def test_absolute_deadband_tracks_last_enqueued_value_per_item() -> None:
    """
    Two independent items with different queues and filters: interleaved drift,
    quality switches and a queue rejection, then a filter modification while
    the previous notification is still unacknowledged.
    """
    rig = InMemorySubscription()
    await rig.create()
    node_a = _add_variable(rig.aspace, 1001, 0.0)
    node_b = _add_variable(rig.aspace, 1002, 100.0)
    mid_a = await rig.add_monitored_item(node_a, HANDLE_A, deadband=1.0, queue_size=2, discard_oldest=True)
    mid_b = await rig.add_monitored_item(node_b, HANDLE_B, deadband=5.0, queue_size=1, discard_oldest=False)

    assert rig.baseline_value(mid_a) == 0.0
    assert rig.baseline_value(mid_b) == 100.0
    assert rig.published == []

    await rig.write(node_a, 0.4)
    await rig.write(node_a, 0.7)
    assert rig.baseline_value(mid_a) == 0.0
    assert rig.queued_values(mid_a) == [0.0]
    await rig.write(node_a, 1.3)
    assert rig.baseline_value(mid_a) == 1.3
    assert rig.queued_values(mid_a) == [0.0, 1.3]

    await rig.write(node_a, 1.4, status=ua.StatusCodes.Uncertain)
    baseline = rig.baseline(mid_a)
    assert baseline is not None
    assert baseline.Value.Value == 1.4
    assert baseline.StatusCode == ua.StatusCode(ua.StatusCodes.Uncertain)
    await rig.write(node_a, 1.45)
    assert rig.baseline_value(mid_a) == 1.45
    assert rig.queued_values(mid_a) == [1.4, 1.45]

    await rig.write(node_b, 103.0)
    assert rig.baseline_value(mid_b) == 100.0
    await rig.write(node_b, 106.0)
    await rig.write(node_b, 107.0)
    assert rig.baseline_value(mid_b) == 100.0
    assert rig.queued_values(mid_b) == [100.0]

    result = await rig.publish()
    assert result.NotificationMessage.SequenceNumber == 1
    assert result.AvailableSequenceNumbers == [1]
    changes = _datachanges_by_handle(result.NotificationMessage)
    assert [dv.Value.Value for dv in changes[HANDLE_A]] == [1.4, 1.45]
    assert changes[HANDLE_A][0].StatusCode == ua.StatusCode(ua.StatusCodes.Uncertain)
    assert _is_good(changes[HANDLE_A][1])
    assert [dv.Value.Value for dv in changes[HANDLE_B]] == [100.0]
    assert _is_good(changes[HANDLE_B][0])
    assert rig.baseline_value(mid_a) == 1.45
    assert rig.baseline_value(mid_b) == 100.0

    assert rig.sub is not None
    modify = ua.ModifyMonitoredItemsParameters(
        ItemsToModify=[
            ua.MonitoredItemModifyRequest(
                MonitoredItemId=mid_a,
                RequestedParameters=ua.MonitoringParameters(
                    ClientHandle=HANDLE_A,
                    Filter=_make_filter(0.5),
                    QueueSize=3,
                    DiscardOldest=True,
                ),
            )
        ]
    )
    mod_results = rig.sub.monitored_item_srv.modify_monitored_items(modify)
    assert mod_results[0].StatusCode.is_good()
    mdata_a = rig.sub.monitored_item_srv._monitored_items[mid_a]
    assert mdata_a.filter.DeadbandValue == 0.5
    assert mdata_a.queue_size == 3
    assert rig.baseline_value(mid_a) == 1.45

    republished = rig.sub.republish(1)
    repub_changes = _datachanges_by_handle(republished)
    assert [dv.Value.Value for dv in repub_changes[HANDLE_A]] == [1.4, 1.45]
    assert [dv.Value.Value for dv in repub_changes[HANDLE_B]] == [100.0]
    assert rig.baseline_value(mid_a) == 1.45
    assert rig.baseline_value(mid_b) == 100.0

    await rig.write(node_a, 2.1)
    assert rig.baseline_value(mid_a) == 2.1
    await rig.write(node_b, 110.0)
    assert rig.baseline_value(mid_b) == 110.0

    result = await rig.publish()
    assert result.NotificationMessage.SequenceNumber == 2
    assert result.AvailableSequenceNumbers == [2]
    changes = _datachanges_by_handle(result.NotificationMessage)
    assert [dv.Value.Value for dv in changes[HANDLE_A]] == [2.1]
    assert [dv.Value.Value for dv in changes[HANDLE_B]] == [110.0]

    rig.sub.publish([2])
    assert rig.sub.republish(2).NotificationData == []
    assert rig.baseline_value(mid_a) == 2.1
    assert rig.baseline_value(mid_b) == 110.0


@pytest.mark.asyncio
async def test_disable_and_reenable_reestablishes_baseline() -> None:
    """Disabling an item drops the baseline; re-enabling reports the current value again."""
    rig = InMemorySubscription()
    await rig.create()
    node = _add_variable(rig.aspace, 1003, 1.0)
    mid = await rig.add_monitored_item(node, 201, deadband=1.0, queue_size=10, discard_oldest=True)
    await rig.write(node, 5.0)
    assert rig.baseline_value(mid) == 5.0

    assert rig.sub is not None
    results = await rig.sub.monitored_item_srv.set_monitoring_mode(ua.MonitoringMode.Disabled, [mid])
    assert results[0].is_good()
    assert rig.baseline(mid) is None

    await rig.write(node, 5.5)
    assert rig.baseline(mid) is None
    assert rig.queued_values(mid) == [1.0, 5.0]

    results = await rig.sub.monitored_item_srv.set_monitoring_mode(ua.MonitoringMode.Reporting, [mid])
    assert results[0].is_good()
    assert rig.baseline_value(mid) == 5.5
    assert rig.queued_values(mid) == [1.0, 5.0, 5.5]


@pytest.mark.asyncio
async def test_invalid_samples_let_next_valid_value_rebuild_baseline() -> None:
    """Errors and value-less samples become the baseline so recovery is always reported."""
    rig = InMemorySubscription()
    await rig.create()
    node = _add_variable(rig.aspace, 1004, 10.0)
    mid = await rig.add_monitored_item(node, 301, deadband=1.0, queue_size=10, discard_oldest=True)

    assert rig.sub is not None
    srv = rig.sub.monitored_item_srv
    handle = next(handle for handle, owner in srv._monitored_datachange.items() if owner == mid)

    await srv.datachange_callback(handle, ua.DataValue(), error=ua.StatusCode(ua.StatusCodes.BadInternalError))
    baseline = rig.baseline(mid)
    assert baseline is not None
    assert baseline.StatusCode == ua.StatusCode(ua.StatusCodes.BadInternalError)

    await rig.write(node, 10.4)
    assert rig.baseline_value(mid) == 10.4

    await srv.datachange_callback(handle, ua.DataValue(ua.Variant(None, ua.VariantType.Null)))
    baseline = rig.baseline(mid)
    assert baseline is not None
    assert baseline.Value.Value is None

    await rig.write(node, 10.6)
    assert rig.baseline_value(mid) == 10.6
