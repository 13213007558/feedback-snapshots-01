# 多层 Mako 模板的版本化来源定位演练

本目录对应「编辑预览 + 多层 include/继承 + 预编译缓存 + 同名文件更新后
旧编译结果仍在渲染」的验收场景，用来核对 `mako.exceptions.RichTraceback`
新增的**可复核来源定位**。

## 三个本地模板

- `templates/shell.mako` —— 继承骨架，定义 `<%block name="content">`。
- `templates/preview.mako` —— 编辑预览主模板（同名文件之后被替换）：
  `<%inherit file="shell.mako"/>`，在继承出来的 `content` 块中
  `<%include file="panel.mako"/>`，真正抛错的是该继承块里的
  `<% raise RuntimeError("OLD-COMPILED-VERSION-BOOM") %>`（v1 第 7 行）。
- `templates/panel.mako` —— 被主模板嵌套 `<%include>` 的片段。

`error_page.mako` 是应用通过 `TemplateLookup(error_handler=...)` 注册的
**正常自定义错误页**，只消费 `RichTraceback` 的结构化定位
（`primary_location` / `locations`），把模板标识、行号、版本指纹和
源码行渲染到公开诊断中。

`replaced/` 存放更新后的同名主模板：

- `preview.runtime.mako` —— 运行失败轮：抛出语句移动到第 10 行，标记改为
  `NEW-FILE-VERSION-BOOM`，用于证明旧编译结果的行号不来自替换后的文件。
- `preview.compile-bad.mako` —— 编译失败轮：第 5 行放入非法控制片段
  `% if trigger_runtime +* 1:`。

## 运行

```sh
# 仓库根目录、使用项目虚拟环境
.venv/bin/python examples/source_location/verify_source_location.py
```

脚本会在系统临时目录下创建独立工作区（打印路径，默认保留以便复核；
设置 `MAKO_DRILL_CLEANUP=1` 可清理），依次执行：

1. 三个模板与自定义错误页先编译、预热（预编译模块写入 `modules/`）。
2. 复制 v1 模板；随后用 `replaced/` 覆盖同名 `preview.mako` 并把 mtime
   调到未来。
3. **运行失败轮**：另一条加载路径重新编译 v2（覆盖确定性模块路径与进程内
   注册表键），而应用仍持有并渲染预热时的旧 `Template`。
4. **编译失败轮**：通过 lookup 重新解析模板，触发 `SyntaxException`，
   应用在请求边界用同一个自定义错误页渲染。

全部 32 项核对通过时输出 `DRILL RESULT: PASS`，退出码为 0。

## 核对链路（脚本中的检查分组）

- **生成代码的错误位置**：traceback 帧的生成代码行（如旧模块第 60 行）
  在被 `ModuleInfo` 固定的旧生成源码中确实是旧抛出语句；用内嵌 metadata
  重建的 `full_line_map` 把它映射回 v1 模板第 7 行。
- **真正触发的模板原文**：`TemplateLocation.source_digest` 等于仓库中 v1
  `preview.mako` 的 sha256；报告行原文含 `OLD-COMPILED-VERSION-BOOM`。
  磁盘上的同名文件已是 v2（新标记在第 10 行），旧第 7 行在新文件上是
  完全不同的内容——证明定位没有读取后来替换的文件。
- **两路输出**：
  - 路线 1：框架内置 `text_error_template()`，输出
    `File ".../preview.mako", line 7, in render_content` 与旧模板原文；
  - 路线 2：应用注册的自定义错误页，输出
    `data-template-id="preview.mako" data-line="7" data-digest=...`
    及 HTML 转义后的旧源码行；两路都不含新标记。
- **本地异常链**：应用错误处理器把原始异常、`__cause__`/`__context__`
  链和完整 traceback 写入本地日志；`RichTraceback.error` 就是原异常对象，
  未被包装或替换。

每轮的两路输出、`locations` 的 JSON、固定的旧生成代码/旧模板原文和本地
链路日志都写入工作区的 `artifacts/` 目录，例如：

```
<workdir>/runtime/artifacts/runtime-text-diagnostic.txt
<workdir>/runtime/artifacts/runtime-custom-error-page.html
<workdir>/runtime/artifacts/runtime-locations.json
<workdir>/runtime/artifacts/runtime-old-preview-generated.py
<workdir>/compile/artifacts/compile-custom-error-page.html
```

> 注：Python 标准库 `traceback` 直接格式化原始 tb 时，生成模块路径上的
> 源码行会经 `linecache` 读取磁盘当前内容；当确定性模块文件被 v2 重写
> 后，原始 traceback 的源码片段可能显示新生成代码的行（异常消息与帧
> 位置仍是旧版本的）。这正是本机制要消除的歧义：公开诊断一律使用
> `ModuleInfo` 固定的旧版本源码与行映射。

## 库 API 速览

```python
from mako.exceptions import RichTraceback

try:
    app.render_preview()
except Exception:
    rt = RichTraceback()  # 也可显式传 error=/traceback=
    primary = rt.primary_location
    print(primary.identifier, primary.lineno)      # preview.mako 7
    print(primary.source_line)                    # 旧版本第 7 行原文
    print(primary.source_digest)                  # 旧模板 sha256
    for loc in rt.locations:                      # 每个框架栈帧一个
        print(loc.template_id, loc.lineno, loc.function)
```

回归测试见 `test/test_source_location.py`（含本脚本的子进程端到端检查）。
