# secure_export

基于 PyYAML 的安全 YAML 配置导出闸门：用安全加载取代旧的 Python 类型解释，
按消费端**准入清单**核对最终产物，失败时返回带行列号的可定位问题并保留原件。

## 模块

- `loader.py`：`AdmissionLoader`（拒绝 `!!python/...`，把自定义标签包装成
  惰性 `CustomTag`）与 `AdmissionDumper`（带标签回写，仅支持安全类型）。
- `policy.py`：`AdmissionPolicy` / `load_policy`，准入清单的标签与类型双门。
- `exporter.py`：`export_configuration`，执行安全解析 → 序列化 → 重新加载 →
  实际类型核对 → 标签准入 → 锚点共享对照 → 原子发布。
- `errors.py`：`Problem` / `ValidationReport` / `ValidationError`，结构化、
  可定位的问题输出。
- `cli.py` / `__main__.py`：命令行入口，失败返回非零退出码。

## 一分钟示例

```python
from secure_export import load_policy, export_configuration

policy = load_policy(open("configs/manifests/billing-consumer.yaml").read())
result = export_configuration(
    "configs/services/billing-service.yaml",
    "out/billing-service.yaml",
    policy,
)
if not result.published:
    print(result.report.render_text())
```

## 保证

- 不发布未通过准入的文件；发布采用临时文件 + 原子替换。
- 任何失败都不修改源文件，也不覆盖既有目标文件。
- 判定基于重新加载后的实际对象与表示树，而非源文本字符串匹配。
- 普通别名的共享对象语义与合并键（`<<`）的复制语义分别给出对照。
