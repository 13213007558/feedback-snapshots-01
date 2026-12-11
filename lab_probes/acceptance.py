"""End-to-end acceptance for application-grouped resource generations.

Scenario from the incident report (one aiohttp service, two sub-applications):

* the ``/report`` sub-app borrows generation-scoped downstream sessions from a
  named ``ResourceGroup``; the ``/health`` sub-app owns a separate group;
* slow report requests hold leases on configuration generation v1 while the
  report downstream connections are cut (server-side transports aborted);
* the original process withdraws the report configuration and restores a v2
  configuration without restarting (same PID, same event loop);
* leases borrowed before the swap keep their v1 resource until their own
  responses end and then return exactly once;
* new report requests are served by the current v2 configuration;
* 200 concurrent-ish health probes against the other sub-app all succeed even
  while the report side is stalled and swapping;
* lease accounting balances on normal completion and cancellation, with no
  duplicate returns;
* process FD count after full quiescence is at most baseline + 3.

Run: ``python3 lab_probes/acceptance.py`` (uses the aiohttp from the working
tree).  Exits non-zero if any acceptance check fails.
"""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import gc
import json
import os
import sys
import time
from types import SimpleNamespace
from typing import Any

from aiohttp import ClientSession, ClientTimeout, TCPConnector, web
from aiohttp.web_resources import ResourceGroupUnavailable, ResourceRegistry

FD_LIMIT_EXTRA = 3
HEALTH_REQUESTS = 200
HEALTH_CONCURRENCY = 16
SETTLE_SECONDS = 0.6


def fd_count() -> int:
    proc_fd = f"/proc/{os.getpid()}/fd"
    if os.path.isdir(proc_fd):
        return len(os.listdir(proc_fd))
    with contextlib.suppress(OSError):
        return len(os.listdir("/dev/fd"))
    return -1


def snapshot_dict(snapshot: Any) -> dict[str, Any]:
    return dataclasses.asdict(snapshot)


class Checker:
    def __init__(self) -> None:
        self.checks: list[tuple[str, bool, str]] = []

    def check(self, name: str, ok: bool, detail: str = "") -> bool:
        self.checks.append((name, bool(ok), detail))
        print(f"[{'PASS' if ok else 'FAIL'}] {name} {detail}".rstrip(), flush=True)
        return bool(ok)

    def failed(self) -> list[tuple[str, bool, str]]:
        return [c for c in self.checks if not c[1]]


async def wait_for(predicate: Any, timeout: float, label: str) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while loop.time() < deadline:
        if predicate():
            return
        await asyncio.sleep(0.02)
    raise AssertionError(f"timed out waiting for {label}")


async def start_backend(name: str, marker: str) -> SimpleNamespace:
    """A real downstream report backend with gated slow/cuttable endpoints."""
    slow_gate = asyncio.Event()
    slow_entered = asyncio.Event()
    state = {"slow_count": 0}
    cut_transports: list[Any] = []
    cut_entered = asyncio.Event()
    cut_gate = asyncio.Event()

    async def slow(request: web.Request) -> web.Response:
        state["slow_count"] += 1
        slow_entered.set()
        await slow_gate.wait()
        return web.json_response({"backend": name, "marker": marker})

    async def cuttable(request: web.Request) -> web.Response:
        cut_transports.append(request.transport)
        cut_entered.set()
        await cut_gate.wait()
        return web.Response(text="cut connection must not deliver this")

    async def fast(request: web.Request) -> web.Response:
        return web.json_response({"backend": name, "marker": f"{name}-fast"})

    async def data(request: web.Request) -> web.Response:
        return web.json_response({"backend": name, "marker": marker})

    app = web.Application()
    app.router.add_get("/slow", slow)
    app.router.add_get("/cuttable", cuttable)
    app.router.add_get("/fast", fast)
    app.router.add_get("/data", data)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    base = f"http://127.0.0.1:{runner.addresses[0][1]}"
    return SimpleNamespace(
        name=name,
        runner=runner,
        base=base,
        slow_gate=slow_gate,
        slow_entered=slow_entered,
        slow_count=state,
        cut_transports=cut_transports,
        cut_entered=cut_entered,
        cut_gate=cut_gate,
    )


async def close_session(session: ClientSession) -> None:
    with contextlib.suppress(Exception):
        await session.close()
    with contextlib.suppress(Exception):
        await session.connector.close()


async def main() -> int:
    checks = Checker()
    fd_base = fd_count()
    print(f"fd baseline={fd_base} python={sys.version.split()[0]}", flush=True)

    old_backend = await start_backend("old-report", "slow-done-v1")
    new_backend = await start_backend("new-report", "data-v2")

    registry = ResourceRegistry()
    report_group = registry.group("report", limit=8)
    health_group = registry.group("health", limit=16)
    sessions: dict[str, ClientSession] = {}

    cfg_v1 = {
        "label": "v1",
        "base": old_backend.base,
        "normal": "/fast",
        "slow": "/slow",
        "cut": "/cuttable",
    }
    cfg_v2 = {
        "label": "v2",
        "base": new_backend.base,
        "normal": "/data",
        "slow": "/slow",
        "cut": "/cuttable",
    }
    cfg_health = {
        "label": "health-v1",
        "base": old_backend.base,
        "normal": "/fast",
    }

    def session_factory(label: str) -> Any:
        def factory() -> ClientSession:
            session = ClientSession(
                connector=TCPConnector(limit=16, limit_per_host=16,
                                       keepalive_timeout=30),
                timeout=ClientTimeout(total=25),
            )
            sessions[label] = session
            return session

        return factory

    gid_v1 = report_group.configure(
        session_factory("v1"), config=cfg_v1, closer=close_session
    )
    health_group.configure(
        session_factory("health"), config=cfg_health, closer=close_session
    )

    server_events = {"report_cancelled": 0, "cut_terminals": []}

    async def report_run(request: web.Request) -> web.Response:
        kind = request.query.get("kind", "normal")
        group = registry.group("report")
        try:
            lease = await group.acquire(owner=f"report:{kind}", timeout=10)
        except ResourceGroupUnavailable:
            return web.json_response({"error": "config_withdrawn"}, status=503)

        cancelled = False
        try:
            cfg = lease.config
            path_key = {"normal": "normal", "slow": "slow",
                        "cut": "cut", "cancel": "slow"}[kind]
            url = cfg["base"] + cfg[path_key]
            async with lease.resource.get(url) as downstream:
                body = await downstream.json()
            return web.json_response(
                {
                    "ok": True,
                    "kind": kind,
                    "generation": lease.generation_id,
                    "config": cfg["label"],
                    "downstream": body,
                }
            )
        except asyncio.CancelledError:
            cancelled = True
            server_events["report_cancelled"] += 1
            raise
        except Exception as exc:  # noqa: BLE001 - terminal business result
            if kind == "cut":
                server_events["cut_terminals"].append(type(exc).__name__)
                return web.json_response(
                    {
                        "ok": False,
                        "kind": "cut",
                        "generation": lease.generation_id,
                        "error": type(exc).__name__,
                    },
                    status=502,
                )
            return web.json_response(
                {"ok": False, "kind": kind,
                 "error": f"{type(exc).__name__}: {exc}"},
                status=502,
            )
        finally:
            lease.release(cancelled=cancelled)

    async def report_config(request: web.Request) -> web.Response:
        payload = await request.json()
        action = payload.get("action")
        group = registry.group("report")
        if action == "withdraw":
            generation = group.withdraw()
        elif action == "v2":
            generation = group.configure(
                session_factory("v2"), config=cfg_v2, closer=close_session
            )
        elif action == "v1":
            generation = group.configure(
                session_factory("v1-again"), config=cfg_v1, closer=close_session
            )
        else:
            raise web.HTTPBadRequest(text=f"unknown action {action!r}")
        return web.json_response(
            {"action": action, "generation": generation,
             "snapshot": snapshot_dict(group.snapshot())}
        )

    async def report_status(request: web.Request) -> web.Response:
        return web.json_response(snapshot_dict(registry.group("report").snapshot()))

    async def status_all(request: web.Request) -> web.Response:
        return web.json_response(
            {"groups": {name: snapshot_dict(snap)
                        for name, snap in registry.snapshot().items()}}
        )

    async def health_ping(request: web.Request) -> web.Response:
        group = registry.group("health")
        lease = await group.acquire(owner="health:ping", timeout=10)
        try:
            cfg = lease.config
            async with lease.resource.get(cfg["base"] + cfg["normal"]) as upstream:
                downstream = await upstream.json()
            return web.json_response(
                {"ok": True, "group": "health",
                 "generation": lease.generation_id, "downstream": downstream}
            )
        finally:
            lease.release()

    report_app = web.Application()
    report_app.router.add_get("/run", report_run)
    report_app.router.add_post("/config", report_config)
    report_app.router.add_get("/status", report_status)

    health_app = web.Application()
    health_app.router.add_get("/ping", health_ping)

    root_app = web.Application()
    root_app.router.add_get("/status", status_all)
    root_app.add_subapp("/report", report_app)
    root_app.add_subapp("/health", health_app)
    root_app.cleanup_ctx.append(registry.cleanup_context)

    main_runner = web.AppRunner(root_app, handler_cancellation=True)
    await main_runner.setup()
    main_site = web.TCPSite(main_runner, "127.0.0.1", 0)
    await main_site.start()
    main_base = f"http://127.0.0.1:{main_runner.addresses[0][1]}"
    print(f"main service on {main_base}", flush=True)

    prober = ClientSession(
        connector=TCPConnector(limit=64),
        timeout=ClientTimeout(total=30),
    )

    async def call_get(url: str) -> tuple[int, Any]:
        async with prober.get(url) as response:
            text = await response.text()
            with contextlib.suppress(json.JSONDecodeError):
                return response.status, json.loads(text)
            return response.status, {"_text": text[:200]}

    async def call_post(url: str, payload: dict[str, Any]) -> tuple[int, Any]:
        async with prober.post(url, json=payload) as response:
            text = await response.text()
            with contextlib.suppress(json.JSONDecodeError):
                return response.status, json.loads(text)
            return response.status, {"_text": text[:200]}

    driver_tasks: list[asyncio.Task[Any]] = []

    try:
        # 1. Warm-up report request on the original v1 configuration.
        status, data = await call_get(f"{main_base}/report/run?kind=normal")
        checks.check(
            "v1_warmup_200_current_config",
            status == 200 and data.get("config") == "v1"
            and data.get("generation") == gid_v1
            and data["downstream"]["marker"] == "old-report-fast",
            f"status={status} data={data}",
        )

        # 2. Two slow report requests on v1, parked in the old downstream.
        slow_tasks = [
            asyncio.create_task(call_get(f"{main_base}/report/run?kind=slow"))
            for _ in range(2)
        ]
        driver_tasks.extend(slow_tasks)
        await wait_for(lambda: old_backend.slow_count["slow_count"] >= 2,
                       5.0, "two old-backend slow entries")
        await asyncio.sleep(0.2)
        checks.check(
            "slow_reports_borrowed_v1",
            report_group.snapshot().generations[0].outstanding >= 2
            and all(not task.done() for task in slow_tasks),
            f"report_snapshot={snapshot_dict(report_group.snapshot())}",
        )

        # 3. Cut the report-side downstream connections (cut cohort).
        cut_task = asyncio.create_task(
            call_get(f"{main_base}/report/run?kind=cut")
        )
        driver_tasks.append(cut_task)
        await old_backend.cut_entered.wait()
        await asyncio.sleep(0.1)
        for transport in old_backend.cut_transports:
            with contextlib.suppress(Exception):
                transport.abort()
        # Release the parked cut handler so the disrupted exchange reaches its
        # terminal; the aborted transport is the actual connection cut.
        old_backend.cut_gate.set()
        cut_status, cut_data = await asyncio.wait_for(cut_task, timeout=8)
        checks.check(
            "downstream_cut_terminates_cut_request_once",
            cut_status == 502 and bool(server_events["cut_terminals"]),
            f"status={cut_status} data={cut_data} "
            f"terminals={server_events['cut_terminals']}",
        )

        # 4. The other sub-app's 200 probes run through the whole disruption.
        health_sem = asyncio.Semaphore(HEALTH_CONCURRENCY)

        async def guarded_health(_index: int) -> tuple[int, Any]:
            async with health_sem:
                return await call_get(f"{main_base}/health/ping")

        async def health_burst() -> list[tuple[int, Any]]:
            return await asyncio.gather(
                *(guarded_health(i) for i in range(HEALTH_REQUESTS))
            )

        health_task = asyncio.create_task(health_burst())
        driver_tasks.append(health_task)
        await asyncio.sleep(0.3)

        # 5. Withdraw the report configuration in the same PID; must return
        #    promptly without waiting for the borrowed slow leases.
        withdraw_started = time.perf_counter()
        w_status, w_data = await call_post(
            f"{main_base}/report/config", {"action": "withdraw"}
        )
        withdraw_elapsed = time.perf_counter() - withdraw_started
        w_snap = w_data.get("snapshot", {})
        gen_v1_snap = next(
            (g for g in w_snap.get("generations", []) if g["id"] == gid_v1), {}
        )
        checks.check(
            "withdraw_prompt_and_marks_old_generation_draining",
            w_status == 200 and w_data.get("action") == "withdraw"
            and w_snap.get("current_generation") is None
            and gen_v1_snap.get("state") == "draining"
            and gen_v1_snap.get("outstanding") == 2
            and withdraw_elapsed < 2.0,
            f"elapsed_ms={withdraw_elapsed * 1000:.1f} snapshot={w_snap}",
        )

        # 6. Status page exposes the shared batch / generation ownership.
        s_status, s_data = await call_get(f"{main_base}/status")
        groups = s_data.get("groups", {})
        checks.check(
            "status_page_shows_grouped_generations",
            s_status == 200 and "report" in groups and "health" in groups
            and groups["report"]["current_generation"] is None
            and any(g["id"] == gid_v1 and g["state"] == "draining"
                    and g["outstanding"] == 2
                    for g in groups["report"]["generations"]),
            f"status={s_status} groups={list(groups)}",
        )

        # 7. New report admission while withdrawn gets an explicit result.
        wd_status, wd_data = await call_get(
            f"{main_base}/report/run?kind=normal"
        )
        checks.check(
            "withdrawn_config_gives_explicit_503",
            wd_status == 503 and wd_data.get("error") == "config_withdrawn",
            f"status={wd_status} data={wd_data}",
        )

        # 8. Already-borrowed v1 resources stay alive and the slow requests
        #    are still running after the withdrawal.
        v1_session = sessions.get("v1")
        checks.check(
            "borrowed_v1_resources_preserved_until_response_end",
            all(not task.done() for task in slow_tasks)
            and v1_session is not None
            and not v1_session.closed
            and not v1_session.connector._closed,
            f"slow_done={[t.done() for t in slow_tasks]} "
            f"v1_closed={getattr(v1_session, 'closed', None)}",
        )

        # 9. Restore the report configuration as v2 (new backend/config).
        r_status, r_data = await call_post(
            f"{main_base}/report/config", {"action": "v2"}
        )
        gid_v2 = r_data.get("generation")
        checks.check(
            "restore_installs_current_v2_config",
            r_status == 200 and isinstance(gid_v2, int) and gid_v2 > gid_v1
            and r_data["snapshot"]["current_generation"] == gid_v2,
            f"status={r_status} data={r_data}",
        )

        # 10. New report requests use the current v2 configuration.
        n_status, n_data = await call_get(f"{main_base}/report/run?kind=normal")
        checks.check(
            "new_reports_use_current_config",
            n_status == 200 and n_data.get("config") == "v2"
            and n_data.get("generation") == gid_v2
            and n_data["downstream"]["backend"] == "new-report"
            and n_data["downstream"]["marker"] == "data-v2",
            f"status={n_status} data={n_data}",
        )

        # 11. Release the old slow source; the parked v1 requests return late,
        #     still attributed to the old generation/config.
        old_backend.slow_gate.set()
        slow_results = await asyncio.gather(*slow_tasks, return_exceptions=True)
        slow_ok = (
            len(slow_results) == 2
            and all(
                isinstance(result, tuple)
                and result[0] == 200
                and result[1].get("config") == "v1"
                and result[1].get("generation") == gid_v1
                and result[1]["downstream"]["marker"] == "slow-done-v1"
                for result in slow_results
            )
        )
        checks.check(
            "old_slow_requests_return_late_on_their_own_generation",
            slow_ok,
            f"results={slow_results}",
        )
        await report_group.wait_generation_closed(gid_v1, timeout=5)

        # 12. Cancellation boundary: cancel an in-flight v2 report request by
        #     dropping the external connection; the handler must observe
        #     cancellation and return its lease exactly once as cancelled.
        cancel_task = asyncio.create_task(
            call_get(f"{main_base}/report/run?kind=cancel")
        )
        driver_tasks.append(cancel_task)
        await new_backend.slow_entered.wait()
        await asyncio.sleep(0.2)
        cancel_task.cancel()
        with contextlib.suppress(asyncio.CancelledError, Exception):
            await cancel_task
        await wait_for(lambda: server_events["report_cancelled"] >= 1,
                       5.0, "server handler cancellation")
        await asyncio.sleep(0.3)
        new_backend.slow_gate.set()

        # 13. Collect the 200 health results.
        health_results = await health_task
        health_ok = sum(
            1 for status, data in health_results
            if status == 200 and data.get("ok") is True
            and data.get("group") == "health"
        )
        latencies: list[float] = []
        checks.check(
            "health_subapp_200_of_200_succeed",
            len(health_results) == HEALTH_REQUESTS and health_ok == HEALTH_REQUESTS,
            f"ok={health_ok}/{HEALTH_REQUESTS}",
        )

        # 14. Exactly-once lease accounting for both groups.
        await asyncio.sleep(0.2)
        report_snap = report_group.snapshot()
        health_snap = health_group.snapshot()
        report_balance = (
            report_snap.acquired_total
            == report_snap.returned_completed + report_snap.returned_cancelled
        )
        health_balance = (
            health_snap.acquired_total
            == health_snap.returned_completed + health_snap.returned_cancelled
            == HEALTH_REQUESTS
        )
        checks.check(
            "leases_returned_exactly_once_completed_and_cancelled",
            report_balance and health_balance
            and report_snap.returned_cancelled >= 1
            and report_snap.duplicate_release_calls == 0
            and health_snap.duplicate_release_calls == 0
            and report_snap.borrowed == 0 and health_snap.borrowed == 0,
            f"report={snapshot_dict(report_snap)} health={snapshot_dict(health_snap)} "
            f"server_cancelled={server_events['report_cancelled']}",
        )
    finally:
        # Cancel any driver requests still parked so their exceptions do not
        # outlive the scenario and their client sockets are closed.
        for task in driver_tasks:
            if not task.done():
                task.cancel()
        if driver_tasks:
            await asyncio.gather(*driver_tasks, return_exceptions=True)
        # Driver side and all servers must release their descriptors.
        with contextlib.suppress(Exception):
            await prober.close()
        with contextlib.suppress(Exception):
            await registry.aclose()
        for backend in (old_backend, new_backend):
            backend.slow_gate.set()
            backend.cut_gate.set()
        with contextlib.suppress(Exception):
            await main_runner.cleanup()
        with contextlib.suppress(Exception):
            await old_backend.runner.cleanup()
        with contextlib.suppress(Exception):
            await new_backend.runner.cleanup()
        await asyncio.sleep(SETTLE_SECONDS)
        gc.collect()
        await asyncio.sleep(0.2)

    fd_final = fd_count()
    fd_delta = fd_final - fd_base
    checks.check(
        "extra_fd_at_most_three_after_quiescence",
        fd_base >= 0 and fd_final >= 0 and fd_delta <= FD_LIMIT_EXTRA,
        f"fd_base={fd_base} fd_final={fd_final} delta={fd_delta}",
    )

    failed = checks.failed()
    summary = {
        "total": len(checks.checks),
        "failed": len(failed),
        "fd_base": fd_base,
        "fd_final": fd_final,
        "fd_delta": fd_delta,
        "report": snapshot_dict(report_group.snapshot()),
        "health": snapshot_dict(health_group.snapshot()),
        "server_cancelled": server_events["report_cancelled"],
        "cut_terminals": server_events["cut_terminals"],
    }
    print("ACCEPTANCE_SUMMARY " + json.dumps(summary, ensure_ascii=False), flush=True)
    print("ACCEPTANCE_RESULT " + ("PASS" if not failed else "FAIL"), flush=True)
    return 0 if not failed else 1


if __name__ == "__main__":
    try:
        exit_code = asyncio.run(main())
    except Exception as exc:  # noqa: BLE001 - top-level probe failure
        print(f"ACCEPTANCE_ERROR {type(exc).__name__}: {exc}", flush=True)
        import traceback

        traceback.print_exc()
        exit_code = 2
    sys.exit(exit_code)
