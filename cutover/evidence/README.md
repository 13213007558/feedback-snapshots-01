# 证据归档

每次 lab 运行的完整机器产物在工作区 `.cutover-run/<experiment>/`
（`verdict.json`、`controller/{forward,rollback}-reconcile.json`、
`sequence-collisions.json`、`lag-samples.jsonl`、`topology.json`、
`acks/*.jsonl`、`done/*.json`、`chaos.json`、`repairs/repairs.jsonl`）。

本目录保存四次代表性运行的关键报告副本与控制台日志：

- `fs28a41f89dbc342a3/` — 短时序快速冒烟（`cli scenario` + 环境变量缩短窗口）。
- `fs9387f6968c574acd/` + `peers3-three-writers-embedded-controller.log` —
  `lab.py --peers 3 python -m cutover.lab_entry`（三个独立写入容器，peer0 内嵌控制器）。
- `fsd49823967c7a4b02/` + `standalone-default.log` — 默认时序
  `python -m cutover.cli scenario`（单容器三 writer 协程）。
- `fs571e436eab594745/` + `peers4-controller.log` —
  `lab.py --peers 4 python -m cutover.lab_entry`（三 writer + 独立控制器容器）。

所有运行 `verdict.json` 顶层 `ok=true`，七个检查项全部 `ok=true`。
