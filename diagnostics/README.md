# 伙伴网关 CORS 决策诊断（低披露）

`cors_gateway_diag.rb` 在进程内驱动真实的 `Rack::Cors` 中间件，不监听端口、
不发起网络请求，用于复现“同一路径的普通请求与预检套用了不同规则”的工单。
脚本在断言失败时以非零状态退出，可直接放进复跑流水线。

## 复跑方式

在仓库根目录任选其一（两者输出的工单视图逐字节一致）：

```sh
# 反馈基线（Ruby 3.3，使用本地 vendored bundle）
sh .feedback/ruby-env.sh ruby diagnostics/cors_gateway_diag.rb

# 系统 Ruby（4.x，仅依赖 rack 与标准库）
ruby diagnostics/cors_gateway_diag.rb
```

## 两段规则与代号

两段 `allow` 块按声明顺序参与匹配，脚本只在对外视图里使用代号，不写出来源或路径字面值：

- `R-REG`：仅登记来源的块，资源条件与默认块在重叠路径上相交。
- `R-DEFAULT`：`origins '*'` 的默认块，路径通配更宽。
- `R-NONE`：没有任何块通过来源与路径判定。
- 来源、路径为虚构的 `.invalid` 名称，仅在内部 trace 中出现。

判定阶段代号与 `Rack::Cors::Result` 的 miss 原因一一对应：

| 阶段 | 含义 | 对应的 miss 原因 |
| --- | --- | --- |
| `S1-ORIGIN` | 逐块来源匹配 | `no-origin`（本配置下不会出现，见下） |
| `S2-PATH` | 通过来源的块内资源路径匹配 | `no-path` |
| `S3-METHOD` | 预检的 `Access-Control-Request-Method` 是否获准 | `deny-method` / `no-method` |
| `S4-HEADER` | 预检的 `Access-Control-Request-Headers` 是否获准 | `deny-header` |
| `APP` | 普通请求穿过中间件进入下游应用 | 不适用 |

## 两类“缺省外观”预检

被拒绝的预检在网络上外观完全相同：HTTP `200`、响应里没有任何
`Access-Control-*` 头、且不进入应用。脚本通过阶段代号把它们分开：

- `PF-01`：来源与路径阶段没有候选（`R-NONE`，停在 `S2-PATH`）。
- `PF-02`/`PF-03`：已有候选，但请求方法未获准（停在 `S3-METHOD`）。
- `PF-04`：已有候选，但请求头未获准（停在 `S4-HEADER`）。

同编号的 `NR-*` 普通请求是对照组。普通请求只走 S1/S2，不做 S3/S4 判定，
因此即使实际方法不属于资源允许集合，只要来源与路径命中就会带上 CORS 头并进入应用。
这正是“普通请求与预检看起来套用不同规则”的根因：方法与请求头是预检专属闸门。

关于 `S1-ORIGIN`：只要存在 `origins '*'` 的默认块，`match_resource` 中的
`origin_matched` 恒为真，中间件不会再返回 `no-origin`。来源差异仍逐块记录在
`s1_origin_reg` / `s1_origin_default` 两列；真正“无候选”在本配置下落为 `S2-PATH`。

## 三项需分别核对的事实

脚本刻意不把以下三者混为一个“成功/失败”结论，内部 trace 分别给出：

1. 实际返回的 CORS 头（`cors_headers`，仅内部 trace，含字面值）。
2. 进入下游应用的次数（`entered_app` 与累计 `app_entry_count_total`）：预检恒为 0，
   普通请求恒为 1。
3. 应用自身的拒绝状态：下游固定返回 `403`，与 CORS 是否允许相互独立。
   例如 `NR-03` 同时具备 CORS 允许头与应用 `403`，证明这是两个层面的决定。

## 阳性证据

`PF-05` 是一次真正被允许的预检（`cors_granted=true`、命中 `R-REG`、停在 S4 通过），
其普通请求对照 `NR-03` 同样命中 `R-REG` 并带 CORS 头，作为整条链路的阳性证据。

## 披露边界

- 工单视图（`TICKET VIEW`）只含探针编号、规则代号、阶段代号和布尔判定，
  不含任何来源、路径、方法名、请求头或响应头字面值。
- 内部 trace（`INTERNAL TRACE`）含字面值与真实响应头，仅供有配置访问权限的工程师核对，
  不应直接外发。
