# Rack CGI / WEBrick 取证对照包 — 离线复算说明

本目录是工单的取证交付物：同一个 Rack 应用（`app/forensic_app.rb`）在两种部署
适配器下实际收到的请求字段、来源分层与可复算证据。主报告见 [`REPORT.md`](REPORT.md)，
逐字段对照表（自动生成）见 [`results/comparison.md`](results/comparison.md)。

## 一键离线复算

```sh
cd forensics
./replay.sh                 # 重新执行全部场景并生成 results/ 与 MANIFEST.sha256
shasum -a 256 -c MANIFEST.sha256   # 校验包内全部文件（含 ../lib 下两个适配器源）
```

- 仅需本机 Ruby（开发环境为 Homebrew Ruby 4.0.7）与标准库；`rack 3.2.8` 与
  `webrick 1.9.1` 的源码已复制到 `vendor/`，复算不访问网络。
- 时间基准固定为 `FORENSIC_REPLAY_AT=2026-12-05T00:00:00+08:00`，因此
  `results/` 中的 JSON 可逐字节复现（可用 `FORENSIC_REPLAY_AT` 覆盖）。
- 可选的真实 TCP 佐证（默认流水线不执行；本沙箱禁止 bind，见
  `results/webrick_live.json` 记录的 EPERM）：

```sh
ruby replay/webrick_live.rb          # 需允许 loopback 绑定，或在沙箱外运行
```

## 目录结构

| 路径 | 作用 |
|---|---|
| `app/forensic_app.rb` | 两个场景共用的唯一 Rack 应用；只输出白名单安全摘要收据 JSON |
| `fixtures/cgi_mount.json` | 机房 A（CGI）的上游 CGI 环境夹具（合成输入，代表网关给予的字段） |
| `fixtures/cgi_mount.raw` | 与该 CGI 环境等价的原始 HTTP 请求行/头 |
| `fixtures/webrick_star.raw` | 机房 B 的合法星号请求原始字节 `OPTIONS * HTTP/1.1` |
| `fixtures/webrick_normal.raw` | WEBrick 普通路径对照请求 |
| `replay/common.rb` | 加载路径、固定时间、JSON/清单与运行时信息 |
| `replay/cgi_entry.rb` | CGI 脚本入口：清空继承环境后导入夹具，执行真实 `Rackup::Handler::CGI` |
| `replay/cgi_harness.rb` | 以独立 Ruby 子进程启动 CGI 入口并解析 CGI wire 响应 |
| `replay/webrick_harness.rb` | 用真实 WEBrick 解析器 + 真实 `Rackup::Handler::WEBrick#service` 驱动原始字节（`DoNotListen`，不绑定端口），同时留存适配器前的 `meta_vars` |
| `replay/run_cgi_mount.rb` | 场景 A 执行器 → `results/cgi_mount.json`、`results/cgi_mount.raw` |
| `replay/run_webrick.rb` | 场景 B/C 执行器 → `results/webrick_star.json`、`results/webrick_normal.json` |
| `replay/scheme_probe.rb` | `https`/scheme 推导矩阵 → `results/scheme_probe.json` |
| `replay/provenance.rb` | 每个字段的来源分类与代码依据（单一事实表） |
| `replay/build_comparison.rb` | 汇总三份收据生成 `results/comparison.json` 与 `results/comparison.md` |
| `replay/make_manifest.rb` | 生成 `MANIFEST.sha256` |
| `replay/webrick_live.rb` | 可选：真实 TCP loopback 收发佐证 |
| `source/` | 被测两个适配器源文件的快照（与仓库 `lib/rackup/handler/` 一致） |
| `vendor/rack-3.2.8/` | Rack 3.2.8 源码（复制自本机 gem） |
| `vendor/webrick-1.9.1/` | WEBrick 1.9.1 源码（复制自 macOS 系统 Ruby 框架自带树） |
| `results/` | 全部运行产物（App 收据、原始 wire、meta_vars、矩阵、对照、环境信息） |

## 复算边界

- 夹具中的域名 `relay.example.test`（`.test` 保留 TLD）、地址 `203.0.113.10`
  （RFC 5737 文档网段）、请求 ID 均为虚构；它们用于证明**适配器变换机制**，
  不代表两个机房的真实环境。真实部署事实的核查清单见 `REPORT.md` 第 6 节。
- 本次运行沙箱禁止 TCP `bind(2)`（EPERM）且拦截 gem 联网，故 WEBrick 场景
  采用“真实解析器 + 真实适配器 service + StringIO”的进程内重放；适配器
  环境映射代码与真实 socket 路径完全相同，差异仅在连接接受层。
