#!/usr/bin/env bash
# =============================================================================
# run_demo.sh —— 可重跑的“两次生成 + 目录清单/页面引用核对”演示。
#
# 流程（每次执行都从头重建演示产物，但两次生成共用同一个输出目录 site/）：
#   0. 选择 Ruby 3.3（与仓库 .feedback/ruby-env.sh 锁定的版本一致）；
#   1. 第 1 次生成：scope=internal —— 全量内部发布，写出 internal 附件与
#      @private 对象页；保存目录清单与页面引用证据；
#   2. 发布范围更新：internal -> public（对应 publish.yml 中切换 --scope，
#      即收紧可外发附件与引用策略）；
#   3. 第 2 次生成：scope=public —— YARD 加 --no-private，只复制
#      public/shared 附件，移除越权页面引用，并镜像清理 site/ 中
#      上一次遗留的受限副本与旧页面；保存清单与引用证据；
#   4. 运行 verify.rb 做断言式核对（存在/缺失、sha256 溯源、HTML 禁词、
#      引用可解析、样式与公开图片）。
#
# 用法：
#   ./run_demo.sh            # 完整跑两遍生成并核对，证据写入 evidence/
#   RUBY=/path/to/ruby ./run_demo.sh
# 可反复执行；结果确定性可复现。
# =============================================================================
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE"

if [ -z "${RUBY:-}" ]; then
  if [ -x /opt/homebrew/opt/ruby@3.3/bin/ruby ]; then
    RUBY=/opt/homebrew/opt/ruby@3.3/bin/ruby
  else
    RUBY=ruby
  fi
fi

EVIDENCE="$HERE/evidence"
mkdir -p "$EVIDENCE"

echo "==> Ruby 解释器：$($RUBY -v 2>&1)"
echo "==> 演示目录：$HERE"

# 重置上一轮演示产物，保证整段“两次生成”可从干净状态重复；
# 注意：两次生成之间不删除 site/ —— 第 2 次必须自行处置第 1 次写出的副本。
rm -rf "$HERE/site" "$HERE/build" "$HERE/state"

section() { printf '\n======================================================================\n%s\n======================================================================\n' "$1"; }

# ---------------------------------------------------------------------------
section "第 1 次生成 / Generation 1：scope=internal（内部全量发布）"
"$RUBY" publish.rb --scope internal 2>&1 | tee "$EVIDENCE/run1-internal.log"

find site -type f | sort > "$EVIDENCE/01-run1-site-files.txt"
find site/attachments -type f | sort > "$EVIDENCE/02-run1-attachments.txt"
{
  echo "# 第 1 次生成后，页面中对受限附件标记的引用（预期：有命中）"
  grep -RInE 'internal-runbook|internal-console' site --include='*.html' || true
} > "$EVIDENCE/03-run1-restricted-references.txt"
grep -RhoE '(href|src)="[^"]*attachments/[^"]*"' site --include='*.html' \
  | sort -u > "$EVIDENCE/04-run1-attachment-refs.txt"

echo "---- 第 1 次后的附件目录清单 ----"
cat "$EVIDENCE/02-run1-attachments.txt"
echo "---- 第 1 次后页面中的受限引用（证据 03）----"
cat "$EVIDENCE/03-run1-restricted-references.txt"

# ---------------------------------------------------------------------------
section "发布范围更新：internal -> public（收紧 publish.yml 生效范围）"
echo "配置文件 publish.yml 中 public.scopes.groups = [public, shared]，"
echo "且 hide_private_objects=true、strip_out_of_scope_references=true。"
echo "第 2 次生成将复用同一输出目录 site/，由 publish.rb 镜像清理旧副本。"

# ---------------------------------------------------------------------------
section "第 2 次生成 / Generation 2：scope=public（公开外发发布）"
"$RUBY" publish.rb --scope public 2>&1 | tee "$EVIDENCE/run2-public.log"

find site -type f | sort > "$EVIDENCE/05-run2-site-files.txt"
find site/attachments -type f | sort > "$EVIDENCE/06-run2-attachments.txt"
{
  echo "# 第 2 次生成后，页面中对受限附件标记的引用（预期：零命中）"
  grep -RInE 'internal-runbook|internal-console' site --include='*.html' || true
  echo "# grep 无输出即表示受限引用已全部移除（grep 退出码 1 = 无匹配）"
} > "$EVIDENCE/07-run2-restricted-references.txt"
grep -RhoE '(href|src)="[^"]*attachments/[^"]*"' site --include='*.html' \
  | sort -u > "$EVIDENCE/08-run2-attachment-refs.txt"

echo "---- 第 2 次后的附件目录清单 ----"
cat "$EVIDENCE/06-run2-attachments.txt"
echo "---- 第 2 次后页面中的受限引用（证据 07，预期为空）----"
cat "$EVIDENCE/07-run2-restricted-references.txt"
echo "---- 第 2 次后全部受管附件引用（证据 08）----"
cat "$EVIDENCE/08-run2-attachment-refs.txt"

# ---------------------------------------------------------------------------
section "独立核对：verify.rb（目录清单 + 页面引用 + 副本溯源）"
"$RUBY" verify.rb 2>&1 | tee "$EVIDENCE/09-verify.txt"

section "完成：证据已写入 $EVIDENCE"
echo "关键证据："
echo "  evidence/01-run1-site-files.txt             第一次生成后的完整目录清单"
echo "  evidence/02-run1-attachments.txt            第一次生成后的附件清单（含 internal）"
echo "  evidence/03-run1-restricted-references.txt  第一次后页面受限引用（有命中）"
echo "  evidence/05-run2-site-files.txt              第二次生成后的完整目录清单"
echo "  evidence/06-run2-attachments.txt             第二次生成后的附件清单（无 internal）"
echo "  evidence/07-run2-restricted-references.txt  第二次后受限引用（零命中）"
echo "  evidence/08-run2-attachment-refs.txt         第二次后全部附件引用"
echo "  evidence/09-verify.txt                       断言式核对结果"
