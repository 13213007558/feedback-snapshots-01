# SNI 分流 × 每站点 ALPN 优先级（pyOpenSSL 可复用接法）

同一个 TLS 入口（一个监听 socket、一个公共 `Context`）按 SNI 把连接切到两个
内部站点的 pyOpenSSL `Context`。两个站点支持同一组应用协议，但服务端优先级
正好相反。本包给出可复用接法，并用内存 BIO 交错握手完成端到端核对。

## 核心接法（为什么 ALPN 一定来自 SNI 最终选中的站点）

OpenSSL 在处理 `ClientHello` 时的顺序是：

1. 先调用入口 `Context` 上的 SNI 回调（`SSL_CTX_set_tlsext_servername_callback`）；
2. SNI 回调里按名字找到站点 `Context`，调用 `Connection.set_context(site_ctx)`
   —— 底层是 `SSL_set_SSL_CTX`，此后该连接的当前 `SSL_CTX` 就是站点 Context；
3. 随后 OpenSSL 才执行 ALPN 选择回调，且回调指针取自**连接当前的 `SSL_CTX`**。

因此：

- 每个站点 `Context` 各自 `set_alpn_select_callback`，闭包绑定本站点的优先级；
  SNI 切换后，本次连接的 ALPN 选择天然由“按 SNI 最终选中的站点”做出；
- 公共入口 `Context` 上的 ALPN 回调就是默认站点的选择策略；无 SNI 或 SNI 未
  命中时不发生切换，只有这个默认回调会被调用；
- 客户端在**连接实例**上调用 `Connection.set_alpn_protos(...)` 会覆盖其
  `Context` 上继承的提议（`SSL_set_alpn_protos` 只影响该 `SSL` 对象），服务端
  ALPN 回调收到的 `offered` 列表就是线上真实提议。

关键代码在 `sni_alpn_router/router.py`：

- `SniAlpnRouter.entry_context`：代理入口 Context，负责证书/默认 ALPN/SNI 分发；
- `SiteSpec(...)`：站点 id、SNI 名、`alpn_priority`（最优先在前）、真实业务入口
  标记、证书材料路径；
- `SniAlpnRouter._on_servername`：SNI 命中即 `conn.set_context(站点Context)`，
  否则保留入口 Context，并写入 `HandshakeRecord`；
- `SniAlpnRouter._make_alpn_callback`：每个 Context 一个回调，按本站优先级与
  本连接**实际提议**求交集，记录 `offered / owner / choice`。

## 文件

- `sni_alpn_router/router.py`：路由器、站点描述、逐连接观测记录、业务标记渲染。
- `sni_alpn_router/biopump.py`：内存 BIO 摆渡、三轮以上交错驱动
  `run_interleaved`、TLS 通道业务收发。
- `sni_alpn_router/materials.py`：用 `cryptography` 生成一套带全部 SAN 的共享
  自签证书/私钥（两个 SNI 站点与默认入口共用）。
- `sni_alpn_router/scenario.py`：参考拓扑（A=`site-a.internal` 优先级
  `[h2, http/1.1]`；B=`site-b.internal` 优先级 `[http/1.1, h2]`；D=无 SNI 默认
  `[h2, http/1.1]`）与批次编排。
- `sni_alpn_router/proxy_server.py`：真实 TCP 入口示例
  （`handle_client` + 线程 accept 循环），与 BIO 验证共用同一路由器。
- `verify_sni_alpn.py`：任务要求的完整验证脚本（83 项断言，退出码非 0 即失败），
  运行后写出 `sni_alpn_verify_report.json`。

## 运行验证

```sh
./.venv/bin/python verify_sni_alpn.py
```

脚本依次执行：

1. 批次 1：A/B/D 三条连接使用相同继承提议 `[h2, http/1.1]`，在同一驱动循环里
   按轮次交错推进（时间线可见每轮 A→B→D 各进一步）。断言 A 协商 `h2`、
   B 协商 `http/1.1`（选择相反）、D 走默认回调协商 `h2`。
2. 批次 2：重建三条连接，仅对 A 的**连接实例**覆盖提议为 `[http/1.1]`。断言 A
   变为 `http/1.1`（且不同于 site-a 配置的首选 `h2`，证明以真实协商为准），
   B/D 的实际提议与选择逐字段不变。
3. 附加：未知 SNI `unknown.example` 回退公共入口 Context 的默认回调。
4. 每条连接都在 TLS 通道内完成 `BUSINESS-PROBE` 业务交换，回包带
   `BUSINESS-ENTRY` / `SITE-ID` / `ALPN-NEGOTIATED`，并与客户端、服务端两侧
   `get_alpn_proto_negotiated()` 的值三方核对。

## 如何接入真实代理

```python
import socket
from sni_alpn_router import ensure_shared_material, build_reference_router

cert, key = ensure_shared_material()          # 生产环境换成既有证书路径
router = build_reference_router(str(cert), str(key))

listener = socket.socket()
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind(("0.0.0.0", 8443))
listener.listen(128)

while True:
    raw, _addr = listener.accept()
    # 生产中把 handle_client 里的“标记回包”替换为向 SiteSpec.business_entry
    # 对应的内部站点转发字节即可；SNI/ALPN/Context 接法完全不变。
    from sni_alpn_router.proxy_server import handle_client
    record = handle_client(raw, router)       # 内部: Connection(entry_context, raw)
    print(record.sni, record.final_site_id, record.server_negotiated)
    raw.close()
```

也可以直接运行示例（需要本机允许监听端口；当前沙箱禁止 bind，需在你自己的
终端执行）：

```sh
./.venv/bin/python -m sni_alpn_router.proxy_server --host 127.0.0.1 --port 8443
```

## 观测四个事实

每条连接的 `HandshakeRecord`（见控制台明细与 JSON 报告）同时给出：

- **实际提议**：`record.offered` —— 服务端 ALPN 回调参数，连接级覆盖后的值；
- **SNI**：`record.sni` 与 `record.routing`（`sni` / `default-no-sni` /
  `unknown-sni`）；
- **SNI 最终 Context**：`record.final_context_label`、
  `record.final_site_id`，并用 `server_conn.get_context() is
  router.context_for_site(...)` 做对象身份核对；
- **选择的协议**：`record.callback_selection`（回调决定）、
  `record.server_negotiated` / `record.client_negotiated`（双方线上协商值）；
- **真实业务入口**：`record.business_entry_marker` 与业务回包中的
  `BUSINESS-ENTRY`、`ALPN-NEGOTIATED`。

## 注意事项

- 所有 `set_alpn_select_callback` / `set_tlsext_servername_callback` /
  `set_alpn_protos` 都必须在创建使用该 Context 的 `Connection` 之前完成
  （pyOpenSSL 的 `@_require_not_used` 约束）。
- 不要用入口 Context 上配置的 ALPN 列表或站点优先级当“结果”；真实选择只认
  回调返回值与双方 `get_alpn_proto_negotiated()`，本验证对此有显式交叉断言。
- 连接级 `set_alpn_protos` 只影响该 `Connection`；共享客户端 Context 的继承
  提议与其他连接不受影响（批次 2 已证明）。
- 两个 SNI 站点共用同一套证书材料完全可行；证书含对应 SAN 即可。默认站点仍按
  既有方式在入口 Context 上 `use_certificate_chain_file` /
  `use_privatekey_file` 接入。
