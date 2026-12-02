# frozen_string_literal: true

#  rack-cors 跨域批次发布：只读预演 → 主动确认 → 整批接通 → 真实预检/业务请求
#
# 运行方式（任务自带 Ruby 3.3 + 锁定依赖环境，从仓库根目录执行）:
#   sh .feedback/ruby-env.sh ruby examples/release_preview/demo.rb
#
# 也可以直接用装有 rack 的 Ruby 运行:
#   ruby examples/release_preview/demo.rb
#
# 加 --interactive 可在正式批次确认门处由操作者手工输入批准令牌:
#   sh .feedback/ruby-env.sh ruby examples/release_preview/demo.rb --interactive
#
# 本脚本不监听端口、不访问网络：所有“真实请求”都经过真正的 Rack::Cors
# 中间件调用链（Rack::MockRequest 构造 env，cors.call(env)），预演则由
# Preview 用候选批次的同一套组/资源顺序与判定谓词计算，并与接通后的实际
# 响应逐请求比对。

require 'json'
require_relative '../../lib/rack/cors'

INTERACTIVE = ARGV.include?('--interactive')
FAILURES = []

def record_check(name, condition, detail = nil)
  if condition
    puts "  [PASS] #{name}#{detail ? " — #{detail}" : ''}"
  else
    puts "  [FAIL] #{name}#{detail ? " — #{detail}" : ''}"
    FAILURES << name
  end
end

def banner(title)
  puts
  puts '#' * 84
  puts "# #{title}"
  puts '#' * 84
end

def step(title)
  puts
  puts ">>> #{title}"
  puts '-' * 84
end

# 业务路由：订单资源，读走 GET、写走 POST，其余返回 404。
BusinessApp = lambda do |env|
  case [env['REQUEST_METHOD'], env['PATH_INFO']]
  when ['GET', '/api/orders']
    body = JSON.generate(orders: [{ id: 'ORD-1001', status: 'paid' },
                                  { id: 'ORD-1002', status: 'shipped' }],
                         served_by: 'business-app')
    [200, { 'content-type' => 'application/json; charset=utf-8' }, [body]]
  when ['POST', '/api/orders']
    body = JSON.generate(order: { id: 'ORD-20261202-001', status: 'created' },
                         created_by: 'ops-console')
    [201, { 'content-type' => 'application/json; charset=utf-8' }, [body]]
  else
    body = JSON.generate(error: 'not_found', method: env['REQUEST_METHOD'], path: env['PATH_INFO'])
    [404, { 'content-type' => 'application/json; charset=utf-8' }, [body]]
  end
end

def origin_labels(group)
  group.origin_specs.map do |origin|
    case origin
    when Regexp then "/#{origin.source}/"
    when Proc then '<Proc>'
    else origin.to_s
    end
  end
end

def print_batch_rules(batch, indent: '  ')
  batch.groups.each_with_index do |group, gi|
    puts "#{indent}组##{gi + 1} allow 块 | 公共来源=#{group.public_resources?} | origins=#{origin_labels(group).inspect}"
    group.resources.each do |resource|
      headers = resource.headers == :any ? 'any' : (resource.headers || []).join(',')
      puts "#{indent}  resource #{resource.path.inspect} methods=[#{resource.methods.map(&:upcase).join(', ')}] " \
           "headers=[#{headers}] max_age=#{resource.max_age}"
    end
  end
end

# 用与预演完全相同的 env 构造器，把请求真正送进已安装的 Rack::Cors 中间件。
def live_call(cors, descriptor)
  env = Rack::Cors::Preview.env_for(descriptor)
  status, headers, body = cors.call(env)
  result = env[Rack::Cors::ENV_KEY]
  body_text = body.respond_to?(:each) ? body.map { |part| part.to_s }.join : body.to_s
  { status: status, headers: headers || {}, body: body_text, result: result }
end

def print_live_result(label, call)
  res = call[:result]
  puts "  #{label}"
  puts "    HTTP #{call[:status]}  rack.cors => preflight=#{res&.preflight?} hit=#{res&.hit?} " \
       "miss_reason=#{res&.miss_reason.inspect}"
  call[:headers].each do |key, value|
    puts "    #{key}: #{value}" if key.to_s.downcase.start_with?('access-control-') || key.to_s.downcase == 'vary'
  end
  if call[:body] && !call[:body].empty?
    puts "    业务响应体: #{call[:body][0, 160]}"
  end
end

# 预演预测与接通后真实结果必须在命中结论、缺失原因和 CORS 头上一致。
def prediction_matches?(report, call)
  res = call[:result]
  return false unless res
  return false if res.hit? != report.hit?
  return false if res.preflight? != report.preflight?
  return false if res.miss_reason != report.miss_reason
  report.cors_headers.all? do |key, expected|
    actual = call[:headers][key]
    actual.to_s == expected.to_s
  end
end

def descriptor_line(desc)
  method = desc[:method]
  if desc[:preflight_method]
    "#{method} #{desc[:path]} (预检 ACRM=#{desc[:preflight_method]}" \
      "#{desc[:request_headers] ? ", ACRH=#{desc[:request_headers]}" : ''}) Origin=#{desc[:origin]}"
  else
    "#{method} #{desc[:path]} Origin=#{desc[:origin]}"
  end
end

# ---------------------------------------------------------------------------
banner('rack-cors 同批跨域规则发布演练：预演 / 批准 / 真预检 / 业务请求')
rack_version = defined?(Rack::VERSION) ? Rack::VERSION : '?'
puts "Ruby #{RUBY_VERSION}  Rack #{rack_version}  rack-cors #{Rack::Cors::VERSION}  交互模式=#{INTERACTIVE}"
puts '场景：业务资源 /api/orders 由两组“正常配置”分别覆盖不同方法——'
puts '      组1（商城来源）只读 GET/HEAD；组2（运维控制台来源）写 POST/PUT/PATCH/DELETE。'

# ---------------------------------------------------------------------------
# 0. 当前已装配置（v1）：线上中间件此刻正在服务的规则。
# ---------------------------------------------------------------------------
step('0. 已装配置 prod-v1-order-readonly（发布前正在服务）')
installed = Rack::Cors::Batch.build(
  id: 'prod-v1-order-readonly',
  note: '当前已装：仅商城来源对订单资源的只读 CORS 规则'
) do
  allow do
    origins 'https://shop.example.com'
    resource '/api/orders', methods: %i[get head], headers: %w[content-type x-order-token], max_age: 3600
  end
end
print_batch_rules(installed)

configuration = Rack::Cors::Configuration.new(installed.groups, version: 1)
cors = Rack::Cors.new(BusinessApp, configuration: configuration)
manager = Rack::Cors::ReleaseManager.new(configuration, active: installed)
puts "  中间件与发布管理器共享同一个 Configuration 指针；当前 revision=#{configuration.version}"

shop_get = { method: 'GET', path: '/api/orders', origin: 'https://shop.example.com' }
ops_post = { method: 'POST', path: '/api/orders', origin: 'https://ops.example.com' }

# ---------------------------------------------------------------------------
# 第一幕：一个高风险候选批次被操作者拒绝 —— 已装 v1 继续服务。
# ---------------------------------------------------------------------------
banner('第一幕 · 拒绝候选批次：未确认的整批候选不改变真实响应')
step('1.1 暂存草稿批次 candidate-draft-wildcard（任意来源 + 任意方法）')
risky = manager.stage(
  id: 'candidate-draft-wildcard',
  note: '草稿：想对 /api/orders 放开任意来源与方法'
) do
  allow do
    origins '*'
    resource '/api/orders', methods: :any, headers: :any
  end
end
puts "  候选批次指纹(规则版本): #{risky.fingerprint}"
puts "  管理器状态 candidate=#{manager.status[:candidate][:id]} active=#{manager.status[:active][:id]} rev=#{manager.status[:active][:revision]}"

risky_probe = {
  method: 'OPTIONS', path: '/api/orders', origin: 'https://attacker.example',
  preflight_method: 'DELETE', request_headers: 'x-evil-token'
}
step('1.2 只读预演该草稿对攻击来源 DELETE 预检的实际匹配顺序')
risky_report = manager.preview_one(risky_probe)
risky_report.to_text

step('1.3 操作者在确认入口选择“拒绝”（reject），候选整批丢弃')
rejection = manager.reject!(actor: 'operator:lin-release', reason: '通配来源+全方法风险过高，不予发布')
puts "  拒绝回执: batch=#{rejection.batch_id} token=#{rejection.token} actor=#{rejection.actor}"
puts "  拒绝后状态: active=#{manager.status[:active][:id]} rev=#{manager.status[:active][:revision]} " \
     "candidate=#{manager.status[:candidate].inspect}"
record_check('拒绝后活动版本仍是已装 v1 且 revision 不变',
             manager.active.id == installed.id && configuration.version == 1)

step('1.4 拒绝后真实请求仍由已装 v1 服务')
attack_live = live_call(cors, risky_probe)
print_live_result('攻击来源 DELETE 预检（v1 无通配规则）', attack_live)
record_check('攻击来源预检无 CORS 头且结果 no-origin',
             attack_live[:result]&.miss_reason == 'no-origin' &&
             attack_live[:headers]['access-control-allow-origin'].nil?)

v1_shop = live_call(cors, shop_get)
print_live_result('商城 GET /api/orders 业务请求（v1 照常服务）', v1_shop)
record_check('已装 v1 继续为商城来源返回 ACAO',
             v1_shop[:headers]['access-control-allow-origin'] == 'https://shop.example.com')

v1_ops = live_call(cors, ops_post)
print_live_result('运维来源 POST（v1 尚未包含运维组）', v1_ops)
record_check('运维来源在 v1 下尚未获得 CORS（no-origin）',
             v1_ops[:result]&.miss_reason == 'no-origin' &&
             v1_ops[:headers]['access-control-allow-origin'].nil?)

# ---------------------------------------------------------------------------
# 第二幕：正式批次 v2（两组正常配置覆盖同一资源的不同方法）—— 只读预演。
# ---------------------------------------------------------------------------
banner('第二幕 · 正式批次 orders-method-split 的只读预演（实际匹配顺序解释）')
step('2.1 暂存正式批次：同一资源 /api/orders，组1管读、组2管写')
batch = manager.stage(
  id: 'batch-orders-method-split',
  note: '订单资源跨域发布：商城/移动商城只读 + 运维控制台写'
) do
  allow do
    origins 'https://shop.example.com', 'https://mobile.shop.example.com'
    resource '/api/orders',
             methods: %i[get head],
             headers: %w[content-type x-order-token],
             expose: ['X-Order-Id'],
             max_age: 600
  end

  allow do
    origins 'https://ops.example.com'
    resource '/api/orders',
             methods: %i[post put patch delete],
             headers: %w[content-type x-order-token x-request-id],
             max_age: 120
  end
end
print_batch_rules(batch)
puts "  批次指纹（预演与确认绑定的规则版本+顺序）: #{batch.fingerprint}"

PROBES = [
  {
    name: '读预检·商城 GET',
    method: 'OPTIONS', path: '/api/orders', origin: 'https://shop.example.com',
    preflight_method: 'GET', request_headers: 'content-type,x-order-token'
  },
  {
    name: '写预检·运维 POST',
    method: 'OPTIONS', path: '/api/orders', origin: 'https://ops.example.com',
    preflight_method: 'POST', request_headers: 'content-type,x-order-token,x-request-id'
  },
  {
    name: '顺序陷阱·商城 POST',
    method: 'OPTIONS', path: '/api/orders', origin: 'https://shop.example.com',
    preflight_method: 'POST'
  },
  {
    name: '业务请求·商城 GET',
    method: 'GET', path: '/api/orders', origin: 'https://shop.example.com'
  },
  {
    name: '业务请求·运维 POST',
    method: 'POST', path: '/api/orders', origin: 'https://ops.example.com'
  }
].freeze

step('2.2 对 5 个具体请求逐一预演，输出按实际匹配顺序的规则解释')
reports = manager.preview(PROBES)
reports.each_with_index do |report, index|
  puts
  puts "----- 预演 #{index + 1}/#{PROBES.length}：#{PROBES[index][:name]} -----"
  puts "请求: #{descriptor_line(PROBES[index])}"
  report.to_text
end

step('2.3 确认前的线上不变性：候选批次尚未生效，真实流量仍是 v1 行为')
pre_approve_ops = live_call(cors, PROBES[1])
print_live_result('运维 POST 预检（批准前）', pre_approve_ops)
record_check('未确认批次不改变真实响应：运维 POST 仍 no-origin',
             pre_approve_ops[:result]&.miss_reason == 'no-origin')
record_check('预演报告数量与请求数量一致', reports.length == PROBES.length)
record_check('预演全部绑定同一批次指纹',
             reports.all? { |r| r.batch.fingerprint == batch.fingerprint })

# ---------------------------------------------------------------------------
# 第三幕：操作者主动批准（确认入口），整批原子生效。
# ---------------------------------------------------------------------------
banner('第三幕 · 操作者主动批准：确认令牌绑定预演指纹，整批一次生效')
approved = true
if INTERACTIVE
  puts "上方预演指纹 token: #{batch.token}（完整指纹 #{batch.fingerprint}）"
  print '请输入批准令牌（yes 或指纹前 12 位）确认发布；输入 no 拒绝: '
  answer = $stdin.gets
  answer = answer&.strip&.downcase
  if answer.nil? || answer.empty?
    puts '  （无交互输入，演练按脚本默认执行批准）'
  elsif %w[no n reject 拒绝].include?(answer)
    approved = false
  elsif answer == 'yes' || answer == 'approve' || answer == batch.token ||
        batch.fingerprint.start_with?(answer)
    approved = true
  else
    puts "  令牌不匹配，确认入口拒绝本次批准（演练将走拒绝分支）。"
    approved = false
  end
else
  puts '  （非交互演练）值班操作者核对预演报告后，调用确认入口：'
  puts "  manager.approve!(fingerprint: #{batch.token.inspect}, actor: 'operator:wang-release')"
end

if approved
  activation = manager.approve!(
    fingerprint: batch.fingerprint,
    actor: 'operator:wang-release',
    reason: '预演覆盖读/写两组方法拆分，结论与业务路由影响已评审'
  )
  puts "  批准回执: revision=#{activation.revision} batch=#{activation.batch_id} " \
       "token=#{activation.token} groups=#{activation.groups_count} actor=#{activation.actor}"
  record_check('批准后 Configuration 版本推进且整批两组同时就位',
               configuration.version == 2 && configuration.groups.length == 2 &&
               manager.active.id == batch.id && manager.candidate.nil?)

  step('3.1 确认入口的版本绑定校验：错误令牌不能激活任何批次')
  guard = manager.stage(id: 'guard-token-check') do
    allow do
      origins 'https://guard.example.com'
      resource '/guard', methods: %i[get]
    end
  end
  mismatch_raised = false
  begin
    manager.approve!(fingerprint: '000000000000', actor: 'operator:wang-release')
  rescue Rack::Cors::ConfirmationMismatch
    mismatch_raised = true
  end
  record_check('错误确认令牌抛出 ConfirmationMismatch 且候选保持未生效',
               mismatch_raised && manager.candidate&.id == 'guard-token-check' &&
               configuration.version == 2)
  guard_rejection = manager.reject!(actor: 'operator:wang-release', reason: '令牌校验演练清理')
  record_check('校验用候选被拒绝后活动批次仍是正式 v2',
               guard_rejection.batch_id == 'guard-token-check' && manager.active.id == batch.id)
else
  rejection = manager.reject!(actor: 'operator:wang-release', reason: '交互式操作者拒绝正式批次')
  puts "  拒绝回执: batch=#{rejection.batch_id} token=#{rejection.token}"
  record_check('交互拒绝后已装 v1 仍服务', configuration.version == 1 && manager.active.id == installed.id)
end

# ---------------------------------------------------------------------------
# 第四幕：批准后，对同一批请求发起“真正预检”（真实中间件 OPTIONS 链）。
# ---------------------------------------------------------------------------
if approved
  banner('第四幕 · 接通后的真正预检（真实 OPTIONS + Access-Control-Request-*）')
  PREFLIGHT_INDEXES = [0, 1, 2]
  PREFLIGHT_INDEXES.each do |index|
    desc = PROBES[index]
    call = live_call(cors, desc)
    report = reports[index]
    step("预检 #{index + 1}/3：#{desc[:name]}")
    print_live_result(descriptor_line(desc), call)
    matched = prediction_matches?(report, call)
    record_check("预检结果与预演一致：#{desc[:origin]} ACRM=#{desc[:preflight_method]}", matched,
                 "预测=#{report.decision_label} 实际=#{call[:result]&.miss_reason || 'hit'}")
  end

  step('4.1 关键顺序证据：商城 POST 预检被首条读规则按 deny-method 独立结束')
  shop_post_live = live_call(cors, PROBES[2])
  record_check('商城 POST 预检无 ACAO 且原因为 deny-method（写组不会越序接管）',
               shop_post_live[:result]&.miss_reason == 'deny-method' &&
               shop_post_live[:headers]['access-control-allow-origin'].nil?)

  # -------------------------------------------------------------------------
  # 第五幕：业务请求（真实业务应用 + CORS 头合并 + Vary）。
  # -------------------------------------------------------------------------
  banner('第五幕 · 业务请求各自得到的结果（真实业务应用响应 + CORS 头）')
  [3, 4].each do |index|
    desc = PROBES[index]
    call = live_call(cors, desc)
    report = reports[index]
    step("业务请求 #{index - 2}/2：#{desc[:name]}")
    print_live_result(descriptor_line(desc), call)
    matched = prediction_matches?(report, call)
    expected_status = desc[:method] == 'POST' ? 201 : 200
    record_check("业务响应状态正确：#{desc[:method]} #{desc[:path]}", call[:status] == expected_status,
                 "HTTP #{call[:status]}")
    record_check("业务请求 CORS 结果与预演一致：#{desc[:origin]}", matched)
  end

  step('5.1 无 Origin 的普通业务请求不受 CORS 影响，应用正常返回')
  plain_env = Rack::MockRequest.env_for('/api/orders', method: 'GET')
  plain_status, plain_headers, plain_body = cors.call(plain_env)
  puts "    HTTP #{plain_status}  body=#{plain_body.map(&:to_s).join[0, 120]}"
  record_check('无 Origin 请求正常到达业务应用且不带 ACAO',
               plain_status == 200 && plain_headers['access-control-allow-origin'].nil?)

  # -------------------------------------------------------------------------
  # 收尾：总对照表 + 结论。
  # -------------------------------------------------------------------------
  banner('演练总结 · 预演结论 vs 接通后实际结果')
  puts format('  %-24s | %-40s | %-22s | %s', '请求', '预演结论', '实际结果', '一致')
  puts '  ' + '-' * 92
  PROBES.each_with_index do |desc, index|
    call = live_call(cors, desc)
    report = reports[index]
    actual = call[:result]&.preflight? ? "preflight:#{call[:result]&.miss_reason || 'hit'}"
                                      : "cors:#{call[:result]&.miss_reason || 'hit'}"
    agree = prediction_matches?(report, call)
    puts format('  %-24s | %-40s | %-22s | %s',
               desc[:name], report.decision_label, actual[0, 22], agree ? 'YES' : 'NO')
  end
  puts
  history_text = manager.history.map do |entry|
    revision = entry.is_a?(Rack::Cors::Activation) ? entry.revision : entry.active_revision
    action = entry.is_a?(Rack::Cors::Activation) ? 'APPROVE' : 'REJECT'
    "#{action}:#{entry.batch_id}@r#{revision}"
  end.join('  ')
  puts "  发布历史: #{history_text}"
end

puts
if FAILURES.empty?
  puts '=' * 84
  puts 'DEMO RESULT: PASS —— 预演按真实匹配顺序解释规则；主动批准后整批生效；'
  puts '           拒绝候选时已装配置持续服务；预演、真预检与业务请求结果闭环一致。'
  puts '=' * 84
  exit 0
else
  puts '=' * 84
  puts "DEMO RESULT: FAIL —— #{FAILURES.length} 项校验未通过:"
  FAILURES.each { |name| puts "  - #{name}" }
  puts '=' * 84
  exit 1
end
