import asyncio
from dataclasses import dataclass

import pytest

from asyncua import Node, ua, uamethod
from asyncua.crypto.permission_rules import SimpleRoleRuleset, User, UserRole
from asyncua.server.address_space import MethodBindingKind
from asyncua.server.internal_server import InternalServer

pytestmark = pytest.mark.asyncio


@dataclass
class CallbackRecord:
    name: str
    parent: ua.NodeId
    args: tuple


@pytest.fixture
async def model():
    iserver = InternalServer()
    await iserver.init()
    admin = iserver.isession
    aspace = iserver.aspace
    objects = Node(admin, ua.ObjectIds.ObjectsFolder)
    idx = 2

    base_type = Node(admin, ua.NodeId(ua.ObjectIds.BaseObjectType))
    device_type = await base_type.add_object_type(idx, "AuthDeviceType")

    inherited_records: list[CallbackRecord] = []

    @uamethod
    def type_reset(parent):
        inherited_records.append(CallbackRecord("type-reset", parent, ()))
        return "type-reset-ok"

    reset_type_method = await device_type.add_method(idx, "Reset", type_reset)
    await reset_type_method.set_modelling_rule(True)

    device = await objects.add_object(idx, "AuthDevice", device_type)
    reset_instance_node = await device.get_child("2:Reset")

    entered = asyncio.Event()
    release = asyncio.Event()
    batch_records: list[CallbackRecord] = []

    @uamethod
    async def barrier_method(parent):
        batch_records.append(CallbackRecord("barrier", parent, ()))
        entered.set()
        await release.wait()
        return "barrier-done"

    @uamethod
    def step_method(parent, value):
        batch_records.append(CallbackRecord("step", parent, (value,)))
        return value + 1

    barrier_node = await device.add_method(idx, "Barrier", barrier_method)
    step_node = await device.add_method(idx, "Step", step_method)

    user = User(role=UserRole.User, name="maint-user")
    user_session = iserver.create_session("maint", user=user, external=False)

    def request(method_node, args=None):
        req = ua.CallMethodRequest()
        req.ObjectId = device.nodeid
        req.MethodId = method_node.nodeid
        req.InputArguments = args or []
        return req

    yield {
        "iserver": iserver,
        "admin": admin,
        "aspace": aspace,
        "device": device,
        "user": user,
        "user_session": user_session,
        "reset_type_method": reset_type_method,
        "reset_instance_node": reset_instance_node,
        "barrier_node": barrier_node,
        "step_node": step_node,
        "entered": entered,
        "release": release,
        "batch_records": batch_records,
        "inherited_records": inherited_records,
        "request": request,
    }
    await iserver.stop()


async def test_batch_decides_each_item_at_its_own_time(model):
    aspace = model["aspace"]
    user = model["user"]
    step_node = model["step_node"]
    barrier_node = model["barrier_node"]
    request = model["request"]
    batch = [request(barrier_node), request(step_node, [ua.Variant(41, ua.VariantType.Int32)])]

    task = asyncio.create_task(model["user_session"].call(batch))
    await model["entered"].wait()

    await aspace.write_attribute_value(step_node.nodeid, ua.AttributeIds.UserExecutable, ua.DataValue(False))
    model["release"].set()
    results = await task

    assert results[0].StatusCode.is_good()
    assert results[1].StatusCode.value == ua.StatusCodes.BadUserAccessDenied
    assert [record.name for record in model["batch_records"]] == ["barrier"]

    second = model["iserver"].method_service.authorize(batch[1], user)
    assert not second.allowed
    assert second.user_executable is False
    assert second.status_code.value == ua.StatusCodes.BadUserAccessDenied


async def test_control_batch_without_revocation_runs_both_callbacks(model):
    request = model["request"]
    batch = [
        request(model["barrier_node"]),
        request(model["step_node"], [ua.Variant(7, ua.VariantType.Int32)]),
    ]
    entered = asyncio.Event()
    release = asyncio.Event()

    async def short_barrier(parent):
        model["batch_records"].append(CallbackRecord("barrier", parent, ()))
        entered.set()
        await release.wait()
        return "ok"

    model["admin"].add_method_callback(model["barrier_node"].nodeid, short_barrier)
    task = asyncio.create_task(model["user_session"].call(batch))
    await entered.wait()
    release.set()
    results = await task

    assert [result.StatusCode.is_good() for result in results] == [True, True]
    assert [record.name for record in model["batch_records"]] == ["barrier", "step"]
    assert model["batch_records"][1].args == (7,)


async def test_inherited_method_resolves_to_type_callback(model):
    request = model["request"]
    req = request(model["reset_instance_node"])
    results = await model["admin"].call([req])

    assert results[0].StatusCode.is_good()
    authorization = model["iserver"].method_service.authorize(req, User(role=UserRole.Admin))
    assert authorization.binding_kind == MethodBindingKind.Inherited
    assert authorization.binding_nodeid == model["reset_type_method"].nodeid
    assert authorization.callback is not None
    assert [record.name for record in model["inherited_records"]] == ["type-reset"]


async def test_instance_override_takes_precedence_over_inherited(model):
    request = model["request"]
    override_records: list[CallbackRecord] = []

    @uamethod
    def override_reset(parent):
        override_records.append(CallbackRecord("override-reset", parent, ()))
        return "override-ok"

    model["admin"].add_method_callback(model["reset_instance_node"].nodeid, override_reset)
    req = request(model["reset_instance_node"])
    results = await model["admin"].call([req])

    assert results[0].StatusCode.is_good()
    authorization = model["iserver"].method_service.authorize(req, User(role=UserRole.Admin))
    assert authorization.binding_kind == MethodBindingKind.Instance
    assert authorization.binding_nodeid == model["reset_instance_node"].nodeid
    assert [record.name for record in override_records] == ["override-reset"]
    assert model["inherited_records"] == []


async def test_type_determination_failures_return_explicit_status(model):
    aspace = model["aspace"]
    request = model["request"]
    user = model["user"]

    unknown_object = ua.CallMethodRequest(ObjectId=ua.NodeId(9999, 2), MethodId=model["step_node"].nodeid)
    assert (
        model["iserver"].method_service.authorize(unknown_object, user).status_code.value
        == ua.StatusCodes.BadNodeIdInvalid
    )

    not_a_method = ua.CallMethodRequest(ObjectId=model["device"].nodeid, MethodId=model["device"].nodeid)
    assert (
        model["iserver"].method_service.authorize(not_a_method, user).status_code.value
        == ua.StatusCodes.BadMethodInvalid
    )

    orphan_type = await Node(model["admin"], ua.NodeId(ua.ObjectIds.BaseObjectType)).add_object_type(
        2, "AuthOrphanType"
    )
    orphan_device = await Node(model["admin"], ua.ObjectIds.ObjectsFolder).add_object(
        2, "AuthOrphanDevice", orphan_type
    )
    orphan_method = await model["device"].add_method(2, "AuthOrphanMethod", model["step_node"])
    unresolvable = ua.CallMethodRequest(
        ObjectId=orphan_device.nodeid,
        MethodId=orphan_method.nodeid,
        InputArguments=[ua.Variant(1, ua.VariantType.Int32)],
    )
    aspace[orphan_method.nodeid].call = None
    authorization = model["iserver"].method_service.authorize(unresolvable, user)
    assert authorization.status_code.value == ua.StatusCodes.BadMethodInvalid
    assert authorization.type_nodeids


async def test_executable_and_user_executable_are_separate_evidence(model):
    aspace = model["aspace"]
    request = model["request"]
    step_node = model["step_node"]

    await aspace.write_attribute_value(step_node.nodeid, ua.AttributeIds.Executable, ua.DataValue(False))
    admin_decision = model["iserver"].method_service.authorize(request(step_node), User(role=UserRole.Admin))
    assert admin_decision.status_code.value == ua.StatusCodes.BadNotExecutable
    assert admin_decision.executable is False
    await aspace.write_attribute_value(step_node.nodeid, ua.AttributeIds.Executable, ua.DataValue(True))

    user_decision = model["iserver"].method_service.authorize(
        request(step_node, [ua.Variant(1, ua.VariantType.Int32)]), User(role=UserRole.User)
    )
    assert user_decision.executable is True
    assert user_decision.user_executable is True

    await aspace.write_attribute_value(step_node.nodeid, ua.AttributeIds.UserExecutable, ua.DataValue(False))
    denied = model["iserver"].method_service.authorize(
        request(step_node, [ua.Variant(1, ua.VariantType.Int32)]), User(role=UserRole.User)
    )
    assert denied.status_code.value == ua.StatusCodes.BadUserAccessDenied
    assert denied.executable is True
    assert denied.user_executable is False


async def test_session_ruleset_denies_anonymous_call_service():
    ruleset = SimpleRoleRuleset()
    call_service = ua.NodeId(ua.ObjectIds.CallRequest_Encoding_DefaultBinary)
    assert ruleset.check_validity(User(role=UserRole.Anonymous), call_service, None) is False
    assert ruleset.check_validity(User(role=UserRole.User), call_service, None) is True
    assert ruleset.check_validity(User(role=UserRole.Admin), call_service, None) is True


async def test_batch_results_keep_input_order_when_a_middle_item_is_denied(model):
    aspace = model["aspace"]
    records: list[tuple] = []

    def make_callback(name):
        @uamethod
        def callback(parent, value):
            records.append((name, value))
            return value

        return callback

    ordered_object = await Node(model["admin"], ua.ObjectIds.ObjectsFolder).add_object(2, "AuthOrderedObject")
    method_one = await ordered_object.add_method(2, "OrderedOne", make_callback("one"))
    method_two = await ordered_object.add_method(2, "OrderedTwo", make_callback("two"))
    method_three = await ordered_object.add_method(2, "OrderedThree", make_callback("three"))

    def request(method_node, value):
        return ua.CallMethodRequest(
            ObjectId=ordered_object.nodeid,
            MethodId=method_node.nodeid,
            InputArguments=[ua.Variant(value, ua.VariantType.Int32)],
        )

    await aspace.write_attribute_value(method_two.nodeid, ua.AttributeIds.UserExecutable, ua.DataValue(False))
    batch = [request(method_one, 10), request(method_two, 20), request(method_three, 30)]
    results = await model["user_session"].call(batch)

    assert [result.StatusCode.name for result in results] == [
        "Good",
        "BadUserAccessDenied",
        "Good",
    ]
    assert records == [("one", 10), ("three", 30)]
    assert results[0].OutputArguments[0].Value == 10
    assert results[2].OutputArguments[0].Value == 30


async def test_live_type_inheritance_change_changes_the_bound_callback(model):
    admin = model["admin"]
    aspace = model["aspace"]
    base_type = Node(admin, ua.NodeId(ua.ObjectIds.BaseObjectType))

    @uamethod
    def ping_a(parent):
        return "A"

    @uamethod
    def ping_b(parent):
        return "B"

    type_a = await base_type.add_object_type(2, "AuthTypeA")
    ping_a_node = await type_a.add_method(2, "AuthPing", ping_a)
    await ping_a_node.set_modelling_rule(True)
    type_b = await base_type.add_object_type(2, "AuthTypeB")
    ping_b_node = await type_b.add_method(2, "AuthPing", ping_b)
    await ping_b_node.set_modelling_rule(True)

    device = await Node(admin, ua.ObjectIds.ObjectsFolder).add_object(2, "AuthRetypedDevice", type_a)
    ping_instance = await device.get_child("2:AuthPing")
    request = ua.CallMethodRequest(ObjectId=device.nodeid, MethodId=ping_instance.nodeid)

    first = model["iserver"].method_service.authorize(request, User(role=UserRole.Admin))
    assert first.binding_kind == MethodBindingKind.Inherited
    assert first.binding_nodeid == ping_a_node.nodeid

    device_node = aspace[device.nodeid]
    for ref in device_node.references[:]:
        if ref.IsForward and ref.ReferenceTypeId == ua.NodeId(ua.ObjectIds.HasTypeDefinition):
            device_node.references.remove(ref)
    retyped = ua.ReferenceDescription()
    retyped.ReferenceTypeId = ua.NodeId(ua.ObjectIds.HasTypeDefinition)
    retyped.NodeId = type_b.nodeid
    retyped.IsForward = True
    retyped.NodeClass = ua.NodeClass.ObjectType
    retyped.BrowseName = aspace.read_attribute_value(type_b.nodeid, ua.AttributeIds.BrowseName).Value.Value
    device_node.references.append(retyped)

    second = model["iserver"].method_service.authorize(request, User(role=UserRole.Admin))
    assert second.binding_kind == MethodBindingKind.Inherited
    assert second.binding_nodeid == ping_b_node.nodeid
    results = await admin.call([request])
    assert results[0].OutputArguments[0].Value == "B"
