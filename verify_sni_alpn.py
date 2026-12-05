#!/usr/bin/env python3
"""端到端验证：同一 TLS 入口按 SNI 切换 pyOpenSSL Context，ALPN 由 SNI
最终选中的站点 Context 决定；内存 BIO 交错推进三个握手。

运行（仓库自带 venv）:
    ./.venv/bin/python verify_sni_alpn.py

验证序列（与任务要求一一对应）:
  批次 1：A(site-a, 优先级 h2>http/1.1) 与 B(site-b, 优先级 http/1.1>h2)
          使用完全相同的继承提议 [h2, http/1.1]，外加 D 无 SNI 默认连接；
          三个握手在同一驱动循环里按轮次交错推进。断言 A=h2、B=http/1.1
          （选择相反）、D=默认回调结果。
  批次 2：新建同样三条连接，仅把 A 这条客户端连接实例的提议覆盖为
          [http/1.1]（Connection.set_alpn_protos）；断言 A 真实选择变为
          http/1.1，而 B/D 以及批次 1 的结果不受影响。
  附加  ：未知 SNI 回退公共入口 Context（默认站点回调）。

所有结论都取自：服务端 ALPN 回调实际收到的提议、回调归属 Context、
Connection.get_alpn_proto_negotiated() 的双方值，以及 TLS 通道内业务入口
回包中的真实标记；不使用任何 Context 上配置的优先级代替真实协商结果。
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import OpenSSL
from OpenSSL import SSL
from sni_alpn_router import (
    ALPN_H2,
    ALPN_HTTP_1_1,
    ensure_shared_material,
    parse_marker_document,
)
from sni_alpn_router.scenario import (
    BATCH_ROLES,
    build_reference_router,
    run_batch,
    run_unknown_sni_batch,
)

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:  # pragma: no cover
    pass


def openssl_version_text() -> str:
    """Read the linked OpenSSL version string (pyOpenSSL 26 exposes enum indices)."""
    try:
        from OpenSSL._util import ffi as _ffi
        from OpenSSL._util import lib as _lib

        return _ffi.string(_lib.OpenSSL_version(SSL.OPENSSL_VERSION)).decode(
            "utf-8", errors="replace"
        )
    except Exception:
        return f"OPENSSL_VERSION_NUMBER=0x{SSL.OPENSSL_VERSION_NUMBER:x}"


OPENSSL_VERSION_TEXT = openssl_version_text()

LINE = "=" * 78
THIN = "-" * 78


class CheckBoard:
    def __init__(self) -> None:
        self.passed = 0
        self.failures: list[str] = []

    def check(self, condition: bool, description: str) -> None:
        if condition:
            self.passed += 1
            print(f"  [通过] {description}")
        else:
            self.failures.append(description)
            print(f"  [失败] {description}")

    def expect_eq(self, actual, expected, description: str) -> None:
        self.check(
            actual == expected,
            f"{description}（实际={actual!r}，期望={expected!r}）",
        )


def render_timeline(batch) -> None:
    print("  交错时间线（每轮按 A→B→D 各推进一步并双向摆渡 BIO）:")
    for entry in batch.timeline:
        states = " ".join(
            f"{s['label'].split('/')[-1]}:"
            f"{'C' if s['client_done'] else '.'}"
            f"{'S' if s['server_done'] else '.'}"
            for s in entry["states"]
        )
        print(
            f"    round {entry['round']:>2}: 摆渡 {entry['bytes_moved']:>5} B | {states} "
            f"(C=客户端握手完成 S=服务端握手完成)"
        )


def print_record_block(role: str, rec, response: bytes, pair, router) -> None:
    final_is_site = pair.server.get_context() is router.context_for_site(
        rec.final_site_id or ""
    )
    print(f"  ● 角色 {role}  记录标签={rec.label}")
    print(f"    实际提议(服务端 ALPN 回调所见) : {rec.offered_text()}")
    print(
        f"    SNI                           : {rec.sni!r}  路由={rec.routing}"
    )
    print(f"    SNI 最终 Context              : {rec.final_context_label}")
    print(f"    连接对象 Context 身份核对     : {final_is_site}")
    print(f"    ALPN 回调归属(最终 Context)  : {rec.alpn_callback_owner}")
    print(
        f"    回调选择 / 服务端协商        : {rec.negotiated_text()} / "
        f"{rec.server_negotiated!r}"
    )
    print(f"    客户端协商(对端视角)         : {rec.client_negotiated!r}")
    print(f"    TLS 版本                      : {rec.tls_version}")
    print(f"    真实业务入口标记             : {rec.business_entry_marker}")
    for line in response.decode("utf-8", errors="replace").splitlines():
        if line:
            print(f"      业务回包 | {line}")


def check_marker(
    board: CheckBoard, role: str, rec, response: bytes, expected_entry: str
) -> dict[str, str]:
    markers = parse_marker_document(response)
    board.check(
        response.startswith(b"BUSINESS-OK"),
        f"{role}: 业务通道回包以 BUSINESS-OK 开头",
    )
    board.expect_eq(
        markers.get("BUSINESS-ENTRY"),
        expected_entry,
        f"{role}: 业务标记指向真实入口 {expected_entry}",
    )
    board.expect_eq(
        markers.get("SITE-ID"),
        rec.final_site_id,
        f"{role}: 标记中的 SITE-ID 与 SNI 最终站点一致",
    )
    marker_alpn = markers.get("ALPN-NEGOTIATED", "").encode("ascii")
    board.check(
        marker_alpn == rec.server_negotiated == rec.client_negotiated,
        f"{role}: 业务标记 ALPN={marker_alpn.decode()!r} 与服务端 "
        f"{rec.server_negotiated!r}、客户端 {rec.client_negotiated!r} 三方一致",
    )
    board.expect_eq(
        rec.business_entry_marker,
        expected_entry,
        f"{role}: 记录保存的业务入口标记与回包一致",
    )
    return markers


def record_to_dict(rec) -> dict:
    return {
        "label": rec.label,
        "sni": rec.sni,
        "routing": rec.routing,
        "offered": [p.decode("ascii", "replace") for p in rec.offered],
        "alpn_callback_owner": rec.alpn_callback_owner,
        "callback_selection": (rec.callback_selection or b"").decode(
            "ascii", "replace"
        ),
        "final_site_id": rec.final_site_id,
        "final_context_label": rec.final_context_label,
        "server_negotiated": (rec.server_negotiated or b"").decode(
            "ascii", "replace"
        ),
        "client_negotiated": (rec.client_negotiated or b"").decode(
            "ascii", "replace"
        ),
        "tls_version": rec.tls_version,
        "business_entry_marker": rec.business_entry_marker,
        "business_alpn": (rec.business_alpn or b"").decode("ascii", "replace"),
        "business_reply": (rec.business_reply or b"").decode(
            "utf-8", "replace"
        ),
        "events": rec.events,
        "error": rec.error,
    }


def main() -> int:
    board = CheckBoard()
    print(LINE)
    print(
        "SNI × ALPN 同一 TLS 入口按 SNI 切换 pyOpenSSL Context —— 内存 BIO 交错验证"
    )
    print(LINE)
    print(f"  Python      : {sys.version.split()[0]}  ({sys.executable})")
    print(f"  pyOpenSSL   : {OpenSSL.__version__}")
    print(f"  OpenSSL     : {OPENSSL_VERSION_TEXT}")

    cert_path, key_path = ensure_shared_material()
    print(f"  共享证书材料: {cert_path}")
    print(
        f"  共享私钥    : {key_path}（两个 SNI 站点与默认入口使用同一套材料）"
    )

    router = build_reference_router(str(cert_path), str(key_path))
    print(f"  公共入口    : {router.context_label(router.entry_context)}")
    print("  拓扑与优先级（配置值仅作对照，结论以真实协商为准）:")
    for role, site_id, sni in BATCH_ROLES:
        site = router.site_for_id(site_id)
        names = site.sni_names[0] if site.sni_names else "<无 SNI，默认回退>"
        prio = [p.decode() for p in site.alpn_priority]
        print(
            f"    {role}: site={site_id:<7} SNI={names:<20} 优先级={prio} "
            f"业务入口={site.business_entry}"
        )

    # ------------------------------------------------------------------
    # 批次 1：相同提议，相反选择
    # ------------------------------------------------------------------
    print("\n" + THIN)
    print("批次 1：A/B/D 三条连接使用相同继承提议 [h2, http/1.1]，交错握手")
    print(THIN)
    batch1 = run_batch(router, "batch1-same-offers")
    render_timeline(batch1)

    print("\n  各连接观测明细:")
    for role, _site_id, _sni in BATCH_ROLES:
        rec = batch1.record(role)
        pair = batch1.pairs[BATCH_ROLES.index((role, _site_id, _sni))]
        print_record_block(role, rec, batch1.responses[role], pair, router)

    print("\n  批次 1 核对（双方协商值 + 真实业务标记）:")
    expected_b1 = {
        "A": dict(
            sni="site-a.internal",
            routing="sni",
            owner="site-a",
            offered=[ALPN_H2, ALPN_HTTP_1_1],
            chosen=ALPN_H2,
            entry="internal://site-a/orders",
            ctx_site="site-a",
        ),
        "B": dict(
            sni="site-b.internal",
            routing="sni",
            owner="site-b",
            offered=[ALPN_H2, ALPN_HTTP_1_1],
            chosen=ALPN_HTTP_1_1,
            entry="internal://site-b/billing",
            ctx_site="site-b",
        ),
        "D": dict(
            sni=None,
            routing="default-no-sni",
            owner="default",
            offered=[ALPN_H2, ALPN_HTTP_1_1],
            chosen=ALPN_H2,
            entry="internal://default-portal/entry",
            ctx_site="default",
        ),
    }
    for index, (role, _site_id, _sni) in enumerate(BATCH_ROLES):
        rec = batch1.record(role)
        pair = batch1.pairs[index]
        exp = expected_b1[role]
        board.expect_eq(
            rec.sni, exp["sni"], f"批次1/{role}: SNI 为 {exp['sni']!r}"
        )
        board.expect_eq(
            rec.routing,
            exp["routing"],
            f"批次1/{role}: 路由类型 {exp['routing']}",
        )
        board.expect_eq(
            rec.alpn_callback_owner,
            exp["owner"],
            f"批次1/{role}: ALPN 回调来自 SNI 最终选中的 {exp['owner']} Context",
        )
        board.expect_eq(
            rec.offered,
            exp["offered"],
            f"批次1/{role}: 服务端回调看到的实际提议与客户端继承提议一致",
        )
        board.expect_eq(
            rec.callback_selection,
            exp["chosen"],
            f"批次1/{role}: 站点优先级回调选择 {exp['chosen']!r}",
        )
        board.expect_eq(
            rec.server_negotiated,
            exp["chosen"],
            f"批次1/{role}: 服务端 Connection 真实协商值 {exp['chosen']!r}",
        )
        board.expect_eq(
            rec.client_negotiated,
            exp["chosen"],
            f"批次1/{role}: 客户端 Connection 真实协商值 {exp['chosen']!r}",
        )
        board.check(
            pair.server.get_context()
            is router.context_for_site(exp["ctx_site"]),
            f"批次1/{role}: 握手后服务端 Connection 的 Context 对象 == {exp['ctx_site']} Context",
        )
        check_marker(
            board, f"批次1/{role}", rec, batch1.responses[role], exp["entry"]
        )
        board.check(
            rec.error is None, f"批次1/{role}: 记录无错误（{rec.error}）"
        )

    board.expect_eq(
        batch1.record("A").server_negotiated,
        ALPN_H2,
        "批次1: 两站点相同提议下 A(site-a, h2 优先) 真实选择 h2",
    )
    board.expect_eq(
        batch1.record("B").server_negotiated,
        ALPN_HTTP_1_1,
        "批次1: 两站点相同提议下 B(site-b, http/1.1 优先) 真实选择 http/1.1",
    )
    board.check(
        batch1.record("A").server_negotiated
        != batch1.record("B").server_negotiated,
        "批次1: A 与 B 选择相反（h2 vs http/1.1），尽管提议完全相同",
    )
    board.check(
        batch1.record("D").alpn_callback_owner == "default"
        and batch1.record("D").server_negotiated == ALPN_H2,
        "批次1: 无 SNI 默认连接只触发公共入口 Context 上的默认 ALPN 回调",
    )

    # ------------------------------------------------------------------
    # 批次 2：单独覆盖 A 这条连接的提议
    # ------------------------------------------------------------------
    print("\n" + THIN)
    print("批次 2：重建三条连接，仅对 A 的连接实例覆盖提议为 [http/1.1]")
    print(
        "        （client Connection.set_alpn_protos，覆盖其 Context 继承提议）"
    )
    print(THIN)
    batch2 = run_batch(
        router,
        "batch2-override-A",
        override_by_role={"A": (ALPN_HTTP_1_1,)},
    )
    render_timeline(batch2)
    print("\n  各连接观测明细:")
    for role, _site_id, _sni in BATCH_ROLES:
        rec = batch2.record(role)
        pair = batch2.pairs[BATCH_ROLES.index((role, _site_id, _sni))]
        print_record_block(role, rec, batch2.responses[role], pair, router)

    print("\n  批次 2 核对（覆盖生效 + 其他连接隔离）:")
    a2 = batch2.record("A")
    b2 = batch2.record("B")
    d2 = batch2.record("D")
    a1 = batch1.record("A")
    b1 = batch1.record("B")
    d1 = batch1.record("D")

    board.expect_eq(
        a2.offered,
        [ALPN_HTTP_1_1],
        "批次2/A: 服务端回调看到的实际提议已被连接实例覆盖为 [http/1.1]",
    )
    board.expect_eq(
        a2.alpn_callback_owner,
        "site-a",
        "批次2/A: 覆盖提议后 ALPN 仍由 SNI 最终选中的 site-a Context 回调处理",
    )
    board.expect_eq(
        a2.server_negotiated,
        ALPN_HTTP_1_1,
        "批次2/A: 覆盖后 A 的真实协商值变为 http/1.1",
    )
    board.expect_eq(
        a2.client_negotiated,
        ALPN_HTTP_1_1,
        "批次2/A: 客户端视角协商值同为 http/1.1",
    )
    board.check(
        a2.server_negotiated != a1.server_negotiated,
        f"批次2/A: 结果相对批次1/A 发生变化（{a1.server_negotiated!r} -> {a2.server_negotiated!r}）",
    )
    board.check(
        router.site_for_id("site-a").alpn_priority[0] == ALPN_H2
        and a2.server_negotiated == ALPN_HTTP_1_1,
        "批次2/A: 真实选择 http/1.1 不同于 site-a 配置的首选 h2 —— 以实际协商为准，未用 Context 配置值代替",
    )
    check_marker(
        board, "批次2/A", a2, batch2.responses["A"], "internal://site-a/orders"
    )

    board.expect_eq(
        b2.offered,
        [ALPN_H2, ALPN_HTTP_1_1],
        "批次2/B: 未覆盖，实际提议仍是继承的完整列表",
    )
    board.expect_eq(
        b2.server_negotiated,
        b1.server_negotiated,
        f"批次2/B: B 的选择保持 {b1.server_negotiated!r} 不变（未受 A 覆盖影响）",
    )
    board.expect_eq(
        b2.client_negotiated,
        b1.client_negotiated,
        "批次2/B: 客户端协商值与批次1/B 一致",
    )
    check_marker(
        board,
        "批次2/B",
        b2,
        batch2.responses["B"],
        "internal://site-b/billing",
    )

    board.expect_eq(
        d2.offered,
        [ALPN_H2, ALPN_HTTP_1_1],
        "批次2/D: 默认连接实际提议仍是继承的完整列表",
    )
    board.expect_eq(
        d2.server_negotiated,
        d1.server_negotiated,
        f"批次2/D: 默认连接选择保持 {d1.server_negotiated!r} 不变",
    )
    board.expect_eq(
        d2.client_negotiated,
        d1.client_negotiated,
        "批次2/D: 客户端协商值与批次1/D 一致",
    )
    check_marker(
        board,
        "批次2/D",
        d2,
        batch2.responses["D"],
        "internal://default-portal/entry",
    )

    board.check(
        [r.offered for r in (b2, d2)]
        == [[ALPN_H2, ALPN_HTTP_1_1], [ALPN_H2, ALPN_HTTP_1_1]],
        "批次2: 同批其他两条连接的实际提议均未被 A 的连接级覆盖污染",
    )

    # ------------------------------------------------------------------
    # 附加：未知 SNI -> 默认入口
    # ------------------------------------------------------------------
    print("\n" + THIN)
    print(
        "附加检查：未知 SNI unknown.example（不在注册表）应回退公共入口 Context"
    )
    print(THIN)
    extra = run_unknown_sni_batch(router)
    render_timeline(extra)
    u = extra.record("U")
    print_record_block("U", u, extra.responses["U"], extra.pairs[0], router)
    board.expect_eq(u.routing, "unknown-sni", "附加/U: 路由标记为 unknown-sni")
    board.expect_eq(
        u.alpn_callback_owner,
        "default",
        "附加/U: 由公共入口 Context 的默认 ALPN 回调选择",
    )
    board.expect_eq(u.server_negotiated, ALPN_H2, "附加/U: 默认策略下协商 h2")
    check_marker(
        board,
        "附加/U",
        u,
        extra.responses["U"],
        "internal://default-portal/entry",
    )
    board.check(
        extra.pairs[0].server.get_context() is router.entry_context,
        "附加/U: 握手后 Context 对象仍是公共入口 Context（未切换）",
    )

    # ------------------------------------------------------------------
    # 全局回调时序（证明交错与归属）
    # ------------------------------------------------------------------
    print("\n" + THIN)
    print("路由器回调时序日志（含交错轮次标记 [rN]）")
    print(THIN)
    for line in router.event_log:
        print("  " + line)

    # ------------------------------------------------------------------
    # 汇总 + JSON 报告
    # ------------------------------------------------------------------
    report_path = (
        Path(__file__).resolve().parent / "sni_alpn_verify_report.json"
    )
    report = {
        "environment": {
            "python": sys.version.split()[0],
            "pyOpenSSL": OpenSSL.__version__,
            "openssl": OPENSSL_VERSION_TEXT,
            "certificate": str(cert_path),
            "private_key": str(key_path),
        },
        "batches": [
            {
                "name": b.name,
                "timeline": b.timeline,
                "records": [record_to_dict(r) for r in b.records.values()],
                "responses": {
                    k: v.decode("utf-8", "replace")
                    for k, v in b.responses.items()
                },
            }
            for b in (batch1, batch2, extra)
        ],
        "checks": {
            "passed": board.passed,
            "failed": len(board.failures),
            "failures": board.failures,
        },
        "router_event_log": router.event_log,
    }
    report_path.write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    print("\n" + LINE)
    if board.failures:
        print(
            f"验证未通过：{board.passed} 项通过，{len(board.failures)} 项失败"
        )
        for item in board.failures:
            print(f"  - {item}")
        print(f"JSON 报告: {report_path}")
        return 1
    print(
        f"全部核对通过：{board.passed} 项检查成功（含双方协商值与真实业务标记交叉核对）"
    )
    print(
        "结论：ALPN 选择来自本连接按 SNI 最终选中的站点 Context；公共 Context 的"
    )
    print("      默认选择仅服务默认连接；连接实例级提议覆盖只影响该连接。")
    print(f"JSON 报告: {report_path}")
    print(LINE)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
