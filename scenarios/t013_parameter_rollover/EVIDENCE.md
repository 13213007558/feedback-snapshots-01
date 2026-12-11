# T013 验证证据（ActiveJob 参数版本滚动切换）

## 代码改动

- `lib/good_job/parameter_format.rb`（新增）：`GoodJob::ParameterFormat`
  版本化参数格式层。提供格式注册/解码器、`_good_job.parameter_format` 标记、
  `resolve!` 严格解析；未标记的标准 ActiveJob 信封只做常数级校验，入队路径零改动。
- `app/models/good_job/job.rb`：
  - 新增 `GoodJob::Job::UnsupportedParameterFormatError < ActiveJobDeserializationError`
    作为无法处理格式的确定拒绝边界；
  - `Job#active_job_data` 在返回给 ActiveJob 执行/反序列化前经过
    `ParameterFormat.resolve!`（持久化的 `serialized_params` 保持原样）；
  - `Job#active_job(ignore_deserialization_errors: true)` 一并吞掉新的
    确定性反序列化错误，保持 Dashboard 丢弃/重试路径的既有语义。
- `lib/good_job.rb`：加载新模块。
- 测试：`spec/lib/good_job/parameter_format_spec.rb`、
  `spec/app/models/good_job/job_parameter_format_spec.rb`。
- 端到端场景：`scenarios/t013_parameter_rollover/`（双库、4 个 lab 容器对等角色）。

## 最终验收运行（全绿）

实验 `fs17952cea32624aee`，2026-12-11T20:56:36Z，
命令 `python3 .lab/lab.py --peers 4 --seconds 220 -- bash -lc 'ruby /work/scenarios/t013_parameter_rollover/run_scene.rb'`，
lab 请求码 0，四个 peer 退出码均为 0，`report.json` 的 `passed: true`，9 项检查全部 MET
（完整 JSON 与逐 peer 回执见 `evidence/fs17952cea32624aee/`，可读报告见
`evidence/FINAL-REPORT.md`）。

关键观测：

- 20 个同号请求 `ARCH-0001..0020`：旧库旧版与新库新版的台账 `args_digest`、
  产物 SHA-256 均与 `Canonical` 原件一致；`artifacts/<old|new>/` 下无跨代文件。
- 目标库预置新版批 `NEW-BATCH-0001..0024`（24）与新 worker 兼容读取的旧版迁移批
  `MIG-LEGACY-0001..0010`（10）全部摘要相符。
- 持续投递：旧库 `archive` 168 行、新库 `archive` 202 行，全部 `finished`、
  `error` 为空、`executions_count = 1`（旧端生产 148、新端生产 148，另有种子批）。
- 确定拒绝 8 个坏格式行（旧库 `reject` 4 + 新库 `reject2` 4）：未知
  `archive-params/future-v9`、`arguments` 非数组、legacy/new 解码器契约失败、
  错代标记；全部以 `GoodJob::Job::UnsupportedParameterFormatError` 终态收尾、
  仅 1 次执行、无产物。
- 同号跨代 `CROSS-0001..0003` 各含新旧两行，交只注册 legacy 解码器的旧代 worker：
  3 条旧版产出正确 `CROSS-*__legacy.bin`；3 条新版被拒绝且错误信息点名
  `archive-params/new-v2`，无 `CROSS-*__new` 台账/产物。
- 平滑重载 `CROSS2-0001..0004` 同号两代共 8 行，交注册两代解码器的 worker：
  8/8 成功、零错误、各执行一次、8 个产物摘要相符。
- 健康入队 P95（交替轮次、并发负载下各 n=400）：标准路径 0.715 ms，
  版本标记路径 0.770 ms，比值 **1.0769 ≤ 1.25**。

纯编解码单测（无需数据库）：

```bash
GEM_HOME=.venv/gems /opt/homebrew/opt/ruby@3.3/bin/ruby \
  scenarios/t013_parameter_rollover/check_parameter_format.rb
# => PARAMETER_FORMAT_UNIT_OK
```

冻结基线命令在改动后仍输出 `baseline OK`。

## 复现

```bash
# 快速冒烟（单容器，LAB_OLD 库）
python3 .lab/lab.py --seconds 150 -- \
  bash -lc 'ruby /work/scenarios/t013_parameter_rollover/run_scene.rb smoke'

# 完整双库四容器验收
python3 .lab/lab.py --peers 4 --seconds 220 -- \
  bash -lc 'ruby /work/scenarios/t013_parameter_rollover/run_scene.rb'
# 产物：scenarios/t013_parameter_rollover/run/<LAB_EXPERIMENT>/{report.json,REPORT.md,results,artifacts,events.jsonl}
# 并自动复制到 scenarios/t013_parameter_rollover/evidence/<LAB_EXPERIMENT>/
```
