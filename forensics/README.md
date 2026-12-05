# pyu2f 认证取证回归（本地可重放）

这套材料让客服在**本地、无真实硬件**的情况下，重放一次 pyu2f 认证，并回答三个问题：

1. 设备清单来自**哪个发现来源**？
2. **哪台设备真的做过版本检查**？版本查询失败后最终选了哪台？
3. 用户最后是**完成触摸交互、自己取消，还是根本没有可用设备**？

## 设计要点

- 只替换设备发现函数 `hidtransport.DiscoverLocalHIDU2FDevices`，
  `hardware.SecurityKey` 与 `u2f.U2FInterface`（版本检查、选择循环、TUP 轮询、
  异常分类）全部走**真实代码**，因此取证结论反映真实调用链，而不是另写的模拟逻辑。
- 两台**虚构设备** `KEY-ALPHA`、`KEY-BRAVO` 在每个场景里呈现**完全相同的发现清单
  与顺序**，只改它们各自的脚本化应答，保证差异来自设备行为而非发现结果。
- 两种失败**刻意区分结局**，避免客服把它们混为一谈：
  - `DEVICE_UNAVAILABLE`：发现到设备但版本检查都不通过，pyu2f 在任何提示之前抛出
    `NoDeviceFoundError`。
  - `USER_CANCELLED`：设备已选中、已提示触摸，用户随后主动中止；中止之后断言
    **不再发起任何设备交互**。

### 关于“用户取消”的建模说明

pyu2f 本身没有“用户说不”的信号：设备返回 `0x6985`（TUPRequired）时它只会继续轮询，
直到 30 次预算耗尽并报 `U2FError(TIMEOUT)`。真实宿主若提供取消按钮，做法是**中止在途
请求而不是继续轮询**。本套材料用专用异常 `UserCancelledError` 表达该中止，从而让
“用户取消”与“超时”“无设备”成为三个可区分的结局，并据此校验取消后零交互。

## 场景矩阵

| 场景 | ALPHA 版本 | BRAVO 版本 | 关键行为 | 选中设备 | 业务结局 |
| --- | --- | --- | --- | --- | --- |
| `S1_version_failover` | 不通过 | 通过 | 版本查询失败后切换另一台并完成 | KEY-BRAVO | COMPLETED |
| `S2_user_cancel` | 通过 | 通过 | 已提示触摸，用户取消，不再交互 | KEY-ALPHA | USER_CANCELLED |
| `S3_normal_control` | 通过 | 通过 | 正常完成的对照 | KEY-ALPHA | COMPLETED |
| `S4_all_unavailable` | 不通过 | 不通过 | 无设备通过版本检查，提示前即失败 | - | DEVICE_UNAVAILABLE |

## 如何重放

在仓库根目录，用项目自带虚拟环境（**仅依赖标准库，无需安装 pytest/mock**）：

```sh
# 方式一：CLI，生成内部/公开双份 JSON 报告并打印对账结果
.venv/bin/python forensics/replay.py

# 方式二：unittest 回归（断言全部取证不变量）
.venv/bin/python -m unittest forensics.forensics_replay_test -v
```

`replay.py` 在任一对账检查失败时以非零码退出，可直接接入流水线。

## 产物与脱敏边界

写入 `forensics/output/`（该目录已被 `.gitignore` 忽略，**不要提交**）：

- `internal_<场景>.json`：**内部材料**，含序列号、USB 路径、vendor/product id、
  内部代号、完整有序事件日志。
- `public_<场景>.json`：**对外材料**，设备只用公开代号 `KEY-ALPHA` / `KEY-BRAVO`
  指代，保留调用次数与版本结论，但剥离一切内部字段及其原始值。
- `reconciliation.json`：13 项对账检查（C1–C13）的通过情况。

脱敏由白名单投影实现，并由 `C13_public_report_redacted` 与
`test_public_reports_never_leak_internal_device_details` 双重校验：任何内部字段名或
其原始值出现在公开报告中都会导致回归失败。

## “取消后是否再发起交互”如何判定

事件日志按序号记录。以 `user_cancel` 事件为分界，统计其后是否还出现
`device_auth` / `device_prompt` / `device_wink` / `device_signature`：

- `S2` 中分界之后计数为 0（检查项 C8），证明取消后未再发起交互；
- 对照 `S3`，正常流程在提示之后继续出现签名事件，二者形成可区分的判据。
