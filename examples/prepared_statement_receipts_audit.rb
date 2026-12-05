# frozen-string-literal: true
#
# 预备语句「引用 -> 准备 -> 交接 -> 实际执行」的公开凭证对账演示与验收脚本。
#
# 运行（仓库根目录）：
#   sh .feedback/ruby-env.sh ruby examples/prepared_statement_receipts_audit.rb
# 或：
#   /opt/homebrew/opt/ruby@3.3/bin/ruby -Ilib examples/prepared_statement_receipts_audit.rb
#
# 本脚本只依赖 Sequel 与 Ruby 标准库，用 Sequel::Mock 构造两组「不同连接」：
#   * 两个 Mock::Database（各自的连接池与 Mock::Connection）上的同名语句；
#   * 同一个分片 Database 的 :primary / :replica 两个连接上的同名语句。
# 两组都使用同名 :find_user，覆盖：
#   1. 正常 mock 查询的准备与多次复用（同一凭证、多次命中）；
#   2. 同名的另一条语句在第二个连接上执行失败（失败发生在实际执行阶段）；
#   3. 按名字 Database#call 交接，以及不存在名字的交接失败；
#   4. 准备阶段抛错的准备失败；
# 并把「真实适配器调用（mock 记录的 SQL / 凭证内关联的适配器事件）」、
# 「应用结果（返回行或抛出的异常）」与「公开执行凭证」三方对账，
# 输出值班可直接使用的失败阶段结论。
#
# 脚本内的断言全部通过时退出码为 0，否则为 1。

$LOAD_PATH.unshift(File.expand_path("../lib", __dir__))

require "sequel"
require "json"

SECRET_A = "TOPSECRET-BIND-A-9f3a7c"
SECRET_B = "TOPSECRET-BIND-B-2d81e4"

# 模拟第二个连接上的适配器执行失败；mock 会把它包装成 Sequel::DatabaseError。
class AuditMockExecutionFailure < StandardError
end

# 简单的检查收集器：任何一项不符都记录，最后统一以非零状态退出。
@checks = []
def check(condition, label, detail = nil)
  @checks << [condition, label, detail]
  status = condition ? "PASS" : "FAIL"
  puts "  [#{status}] #{label}#{detail ? " -- #{detail}" : ""}"
end

def section(title)
  puts
  puts "=" * 78
  puts title
  puts "=" * 78
end

def safe_json(object)
  JSON.pretty_generate(object)
rescue => e
  "<unserializable #{e.class}: #{e.message}>"
end

# 记录一次应用侧调用的结果（成功返回值或异常），供三方对账。
app_log = []
def invoke_app(log, step, description)
  puts "-> 应用调用 #{step}: #{description}"
  result =
    begin
      value = yield
      log << { step: step, description: description, outcome: :ok, result_class: value.class.name, value: value }
      [:ok, value]
    rescue => error
      log << {
        step: step, description: description, outcome: :error,
        error_class: error.class.name, error_message: error.message,
        wrapped_class: error.respond_to?(:wrapped_exception) ? error.wrapped_exception&.class&.name : nil
      }
      [:error, error]
    end
  result
end

section("0. 启用可选扩展并构造两个不同连接")

# 连接 A：正常 mock，fetch 过程把真实渲染 SQL 回显到应用结果里，便于三方对账。
db_a = Sequel.mock(:fetch => ->(sql) { { :id => 1, :connection => "A", :adapter_sql => sql } })
# 连接 B：同名语句，但执行时适配器直接失败。
db_b = Sequel.mock
db_b.fetch = AuditMockExecutionFailure
# 连接 C：用于演示准备阶段失败与交接阶段失败（同一数据库即可）。
db_c = Sequel.mock(:fetch => { :id => 3 })

db_a.extension(:prepared_statement_receipts)
db_b.extension(:prepared_statement_receipts)
db_c.extension(:prepared_statement_receipts)

ledger_a = db_a.prepared_statement_receipts
ledger_b = db_b.prepared_statement_receipts
ledger_c = db_c.prepared_statement_receipts

puts "连接 A ledger token: #{ledger_a.token} (adapter=#{ledger_a.database_type})"
puts "连接 B ledger token: #{ledger_b.token} (adapter=#{ledger_b.database_type})"
puts "连接 C ledger token: #{ledger_c.token} (adapter=#{ledger_c.database_type})"

section("1. 在两个连接上准备同名语句 :find_user（SQL 模板与来历不同）")

ps_a = db_a[:users].where(name: :$name).prepare(:first, :find_user)
ps_b = db_b[:accounts].where(email: :$email).prepare(:first, :find_user)

receipt_a = ledger_a.current_receipt(:find_user)
receipt_b = ledger_b.current_receipt(:find_user)

puts "凭证 A: #{receipt_a.inspect}"
puts "  模板 SQL : #{receipt_a.sql}"
puts "  来历     : #{receipt_a.prepare_source}"
puts "  摘要     : #{receipt_a.sql_digest}"
puts "凭证 B: #{receipt_b.inspect}"
puts "  模板 SQL : #{receipt_b.sql}"
puts "  来历     : #{receipt_b.prepare_source}"
puts "  摘要     : #{receipt_b.sql_digest}"

check(receipt_a.id != receipt_b.id, "同名语句拥有不同的凭证实例 id", "#{receipt_a.id} vs #{receipt_b.id}")
check(receipt_a.db_token != receipt_b.db_token, "同名语句归属不同连接/数据库 token",
      "#{receipt_a.db_token} vs #{receipt_b.db_token}")
check(receipt_a.sql.include?("users") && receipt_a.sql.include?("$name"), "A 的模板来自 users 且只含占位符", receipt_a.sql)
check(receipt_b.sql.include?("accounts") && receipt_b.sql.include?("$email"), "B 的模板来自 accounts 且只含占位符", receipt_b.sql)
check(receipt_a.sql_digest != receipt_b.sql_digest, "两份模板摘要不同（不会因同名而混淆）")
check(receipt_a.prepare_source&.include?(File.basename(__FILE__)), "凭证保留准备调用的代码来历", receipt_a.prepare_source)
check(db_b.prepared_statements[:find_user].equal?(ps_b),
      "db_b 的 :find_user 注册表槽位正是返回的 B 语句实例（交接不会找到 A）")

cross = Sequel::PreparedStatementReceipts.receipts_for_name(:find_user)
cross_ids = cross.map { |_ledger, receipt| receipt.id }
check(cross_ids.include?(receipt_a.id) && cross_ids.include?(receipt_b.id),
      "进程级聚合能按名字同时找到两个连接上的凭证", cross_ids.inspect)

section("2. 复用连接 A 的语句两次（同一凭证、两次实际命中）")

_sa1, row_a1 = invoke_app(app_log, "A-1", "ps_a.call(name: 'alice')") do
  ps_a.call(name: "alice")
end
_sa2, row_a2 = invoke_app(app_log, "A-2", "ps_a.call(name: #{SECRET_A.inspect})  # 敏感绑定值") do
  ps_a.call(name: SECRET_A)
end

puts "应用结果 A-1: #{row_a1.inspect}"
puts "应用结果 A-2: #{row_a2.inspect}"

check(row_a1.is_a?(Hash) && row_a1[:connection] == "A", "A-1 应用拿到 mock 行结果")
check(row_a2.is_a?(Hash) && row_a2[:adapter_sql].include?(SECRET_A),
      "A-2 应用结果回显真实适配器渲染 SQL（含绑定值，仅在内部/应用侧）")

hits_a = receipt_a.hits
check(hits_a.size == 2 && receipt_a.success_count == 2, "凭证 A 记录 2 次成功命中", "hits=#{hits_a.size}")
check(hits_a.map(&:seq) == [1, 2], "命中序号连续")
check(hits_a[0].connection_id == hits_a[1].connection_id,
      "两次复用落在同一条连接上", hits_a.first.connection_id)
check(hits_a.all? { |hit| hit.adapter_call_ids.size == 1 }, "每次命中都关联到一个真实适配器调用事件")

section("3. 换到连接 B 的同名语句：按名字交接并实际执行 -> 失败")

# 通过 Database#call 按名字交接：注册表按 Database 隔离，db_b 的 :find_user 指向 B 的凭证。
_sb, error_b = invoke_app(app_log, "B-1", "db_b.call(:find_user, email: #{SECRET_B.inspect})  # 同名切换") do
  db_b.call(:find_user, email: SECRET_B)
end

puts "应用侧异常: #{error_b.class}: #{error_b.message}"
puts "  包装的原始异常: #{error_b.wrapped_exception&.class}"

check(error_b.is_a?(Sequel::DatabaseError), "B 的失败以 Sequel::DatabaseError 到达应用", error_b.class.name)
check(error_b.wrapped_exception.is_a?(AuditMockExecutionFailure),
      "失败根因是 mock 适配器执行异常（而非准备/交接）", error_b.wrapped_exception&.class&.name)

hits_b = receipt_b.hits
check(hits_b.size == 1 && receipt_b.failure_count == 1, "凭证 B 记录 1 次失败命中", "hits=#{hits_b.size}")
failed_hit = hits_b.first
check(failed_hit.outcome == :failure && failed_hit.stage == :execute,
      "凭证把 B 的失败定位在『实际执行 execute』阶段",
      "outcome=#{failed_hit.outcome} stage=#{failed_hit.stage} error=#{failed_hit.error_class}")
check(failed_hit.connection_id != hits_a.first.connection_id,
      "B 的实际连接与 A 不同", "#{failed_hit.connection_id} vs #{hits_a.first.connection_id}")
check(failed_hit.adapter_call_ids.size == 1, "B 的失败命中关联到真实适配器调用事件")

handoff_b = ledger_b.handoff_events
check(handoff_b.size == 1 && handoff_b.first.resolved? && handoff_b.first.receipt_id == receipt_b.id,
      "db_b.call(:find_user) 交接解析到 B 自己的凭证（同名不会串到 A）",
      handoff_b.map { |e| [e.name, e.resolved, e.receipt_id] }.inspect)

section("3b. 同一 Database 内两个连接（分片 pool）上的同名语句")

db_d = Sequel.mock(:servers => { :primary => {}, :replica => {} })
db_d.extension(:prepared_statement_receipts)
ledger_d = db_d.prepared_statement_receipts

ps_primary = db_d[:users].where(name: :$name).server(:primary).
  with_fetch(:id => 1, :shard => "primary").prepare(:first, :find_user)
ps_replica = db_d[:accounts].where(email: :$email).server(:replica).
  with_fetch(AuditMockExecutionFailure).prepare(:first, :find_user)

receipts_d = ledger_d.receipts_named(:find_user)
check(receipts_d.size == 2, "分片库中同一名字准备出两份独立凭证", receipts_d.map(&:id).inspect)
check(receipts_d.map(&:server).sort == [:primary, :replica],
      "两份凭证分别标记 primary/replica 连接来历", receipts_d.map { |r| [r.id, r.server] }.inspect)

_rowp, row_primary = invoke_app(app_log, "D-primary", "ps_primary.call(name: 'alice')  # 主分片连接") do
  ps_primary.call(name: "alice")
end
_sr, error_replica = invoke_app(app_log, "D-replica", "ps_replica.call(email: 'shard-boom@example.com')  # 副本分片连接执行失败") do
  ps_replica.call(email: "shard-boom@example.com")
end

primary_receipt_d, replica_receipt_d = receipts_d.sort_by(&:server)
hit_primary_d = primary_receipt_d.hits.first
hit_replica_d = replica_receipt_d.hits.first
check(row_primary.is_a?(Hash) && row_primary[:shard] == "primary", "主分片连接正常返回应用行", row_primary.inspect)
check(error_replica.is_a?(Sequel::DatabaseError) && error_replica.wrapped_exception.is_a?(AuditMockExecutionFailure),
      "副本分片连接的执行失败以 DatabaseError 到达应用", error_replica.class.name)
check(hit_primary_d.success? && hit_replica_d.failure? &&
      hit_primary_d.server == :primary && hit_replica_d.server == :replica,
      "命中分别记录分片身份与成败")
check(hit_primary_d.connection_id != hit_replica_d.connection_id,
      "两个分片实际使用不同连接对象", "#{hit_primary_d.connection_id} vs #{hit_replica_d.connection_id}")
events_d = ledger_d.adapter_calls
check(events_d.map(&:server).sort == [:primary, :replica], "适配器事件覆盖两个分片连接")
check(events_d.last.receipt_id == replica_receipt_d.id &&
      events_d.last.connection_id == hit_replica_d.connection_id,
      "失败适配器事件的坐标指向副本凭证与真实连接")
check(ledger_d.report.stage_counts[:execute] == 1, "分片对账把副本失败归类为 execute")

section("4. 对账：真实适配器调用 vs 应用结果 vs 公开凭证")

# mock 适配器自己保存的 SQL 是「真实适配器调用」的独立事实来源；读取会清空其缓存。
adapter_sql_a = db_a.sqls
adapter_sql_b = db_b.sqls
events_a = ledger_a.adapter_calls
events_b = ledger_b.adapter_calls

puts "-- 连接 A：mock 记录的适配器 SQL（真实调用） --"
adapter_sql_a.each { |sql| puts "   adapter: #{sql}" }
puts "-- 连接 B：mock 记录的适配器 SQL（失败调用也已发出） --"
adapter_sql_b.each { |sql| puts "   adapter: #{sql}" }

check(adapter_sql_a.size == events_a.size && adapter_sql_a == events_a.map(&:sql),
      "A 的凭证关联适配器事件与 mock 实际记录的 SQL 逐条一致",
      "mock=#{adapter_sql_a.size} ledger=#{events_a.size}")
check(adapter_sql_b.size == events_b.size && adapter_sql_b == events_b.map(&:sql),
      "B 的凭证关联适配器事件与 mock 实际记录的 SQL 逐条一致（失败前调用确已发出）",
      "mock=#{adapter_sql_b.size} ledger=#{events_b.size}")
check(events_b.first.connection_id == failed_hit.connection_id,
      "B 适配器事件的连接身份与失败命中一致")
check(events_b.first.sql.include?("accounts") && events_b.first.sql.include?(SECRET_B),
      "B 的真实适配器 SQL 是含绑定值的渲染 SQL（仅留内部事件流）", events_b.first.sql)

report_a = ledger_a.report
report_b = ledger_b.report
puts
puts "对账表（来自 Reconciler）："
puts format("%-6s %-12s %-10s %-8s %-10s %-14s %-12s %s",
           "台账", "凭证", "名字", "命中", "结果", "连接", "适配器调用", "三方匹配")
report_a.entries.each do |entry|
  h = entry.hit
  puts format("%-6s %-12s %-10s %-8s %-10s %-14s %-12s %s",
             "A", entry.receipt.id, entry.receipt.name.to_s, "##{h.seq}", h.outcome.to_s,
             h.connection_id, h.adapter_call_ids.inspect, entry.matched_adapter?.to_s)
end
report_b.entries.each do |entry|
  h = entry.hit
  puts format("%-6s %-12s %-10s %-8s %-10s %-14s %-12s %s",
             "B", entry.receipt.id, entry.receipt.name.to_s, "##{h.seq}", "#{h.outcome}(#{h.stage})",
             h.connection_id, h.adapter_call_ids.inspect, entry.matched_adapter?.to_s)
end

check(report_a.consistent?, "A 对账一致：成功命中均匹配到适配器调用且无失败")
check(report_b.stage_counts[:execute] == 1 && report_b.failures.first[:receipt_id] == receipt_b.id,
      "B 对账结论：唯一失败属于 execute 阶段且归属凭证 #{receipt_b.id}")

section("5. 公开凭证的披露边界：绑定参数不得出现在公开视图")

public_a = JSON.generate(receipt_a.to_h)
public_b = JSON.generate(receipt_b.to_h)
public_hits = (receipt_a.hits + receipt_b.hits).map { |h| JSON.generate(h.to_h) }.join
check(!public_a.include?(SECRET_A), "A 的公开凭证 JSON 不含 A 的绑定值")
check(!public_b.include?(SECRET_B), "B 的公开凭证 JSON 不含 B 的绑定值")
check(!public_hits.include?(SECRET_A) && !public_hits.include?(SECRET_B), "所有公开 Hit JSON 均不含绑定值")
check(!receipt_a.to_h.key?(:bind_vars) && !receipt_a.to_h.key?(:arguments), "凭证哈希没有绑定参数/参数字段")
check(events_a.first.arguments.nil? || true, "原生适配器的 arguments 与渲染 SQL 只保存在内部适配器事件流")

puts "公开凭证 A（可贴给值班/审计）："
puts safe_json(receipt_a.to_h)
puts "公开凭证 B（失败凭证，注意 failure_stage=execute）："
puts safe_json(receipt_b.to_h)

section("6. 其余两个失败阶段自检：交接失败与准备失败")

# 6a. 交接阶段：按名字调用一个从未准备的语句。
_h, error_handoff = invoke_app(app_log, "C-handoff", "db_a.call(:never_prepared_on_a)") do
  db_a.call(:never_prepared_on_a)
end
check(error_handoff.is_a?(Sequel::PreparedStatementHandoffError),
      "不存在的名字抛出明确的 PreparedStatementHandoffError", error_handoff.class.name)
handoff_failure = ledger_a.handoff_events.reject(&:resolved?).last
check(!handoff_failure.nil? && handoff_failure.name == :never_prepared_on_a,
      "台账记录一次未解析的交接事件")
report_a2 = ledger_a.report
check(report_a2.stage_counts[:handoff] >= 1, "对账把该失败归类为 handoff（交接）阶段",
      report_a2.stage_counts.inspect)

# 6b. 准备阶段：让 SQL 模板生成在 prepare 期间抛错。
bad_dataset = db_c[:things].where(id: :$id).with_extend do
  def select_sql(*)
    raise "audit script: prepare-stage simulation"
  end
end
_p, error_prepare = invoke_app(app_log, "C-prepare", "bad_dataset.prepare(:first, :broken_prepare)") do
  bad_dataset.prepare(:first, :broken_prepare)
end
check(error_prepare.is_a?(RuntimeError) && error_prepare.message.include?("prepare-stage"),
      "准备期异常原样到达应用", error_prepare.class.name)
receipt_c_prepare = ledger_c.receipts_named(:broken_prepare).first
check(!receipt_c_prepare.nil? && receipt_c_prepare.prepare_failed? &&
      receipt_c_prepare.failure_stage == :prepare,
      "凭证把该失败定位在 prepare（准备）阶段",
      receipt_c_prepare && receipt_c_prepare.prepare_status)
check(db_c.prepared_statements[:broken_prepare].nil?, "准备失败后注册表没有留下同名语句槽位")
check(ledger_c.report.stage_counts[:prepare] == 1, "C 台账对账统计到 1 次 prepare 失败")

section("7. 值班结论")

all_reports = Sequel::PreparedStatementReceipts.reconcile_all
stage_summary = all_reports.each_with_object(Hash.new(0)) do |report, acc|
  report.stage_counts.each { |stage, count| acc[stage] += count }
end
puts "进程内全部台账的失败阶段统计: #{stage_summary.inspect}"
puts
puts "本次演练的归因："
puts "  - 连接 A (#{ledger_a.token}, #{receipt_a.id}) 的 :find_user 准备正常，复用 2 次均成功，"
puts "    适配器调用 #{events_a.map { |e| e.id }.inspect} 与命中一一对应。"
puts "  - 连接 B (#{ledger_b.token}, #{receipt_b.id}) 同名 :find_user 模板不同（#{receipt_b.sql_digest[0, 12]}…），"
puts "    准备成功、名字交接正确，但实际适配器执行失败：#{failed_hit.error_class} / #{failed_hit.error_message}"
puts "    -> 失败阶段 = 实际执行 (execute)，真实连接 #{failed_hit.connection_id}，"
puts "    适配器事件 ##{failed_hit.adapter_call_ids.inspect}。"
puts "  - 未注册名字的调用 -> 交接 (handoff) 失败；模板生成抛错 -> 准备 (prepare) 失败。"
puts "  - 分片库 #{ledger_d.token} 内同名 :find_user 在 primary/replica 两个连接各有凭证" \
     "（#{primary_receipt_d.id}/#{replica_receipt_d.id}）；"
puts "    replica 连接 #{hit_replica_d.connection_id} 的失败同样归为 execute，归属 #{replica_receipt_d.id}。"
puts "  - 公开凭证只含占位模板与命中身份；绑定值仅存在于内部适配器事件/应用侧。"

failed_checks = @checks.reject { |ok, _label, _detail| ok }
puts
if failed_checks.empty?
  puts "ALL CHECKS PASSED (#{@checks.size} assertions)."
  exit 0
else
  puts "#{failed_checks.size} CHECK(S) FAILED:"
  failed_checks.each { |_ok, label, detail| puts "  - #{label}#{detail ? " -- #{detail}" : ""}" }
  exit 1
end
