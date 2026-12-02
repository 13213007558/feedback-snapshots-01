#!/usr/bin/env ruby
# frozen_string_literal: true

# End-to-end verification for Rack::HeaderPropagation + Rack::RepresentationCache.
#
# It drives a real Rack stack through Rack::MockRequest (actual Rack calls,
# including Rack::Lint validation) and prints the evidence required by the
# gateway scenario:
#
#   1. normal 200 for a business representation (with an original duplicate
#      header kept as an Array value),
#   2. cache hit that never executes the application,
#   3. a 304 terminated inside the conditional-check layer
#      (Rack::LazyConditionalGet's early short-circuit on If-Modified-Since),
#   4. a 304 in which the application participates (If-None-Match / ETag),
#   5. the updated-version 200 after a write that invalidates the cache,
#   6. the same sequence with the conditional-check and response-header layers
#      swapped, comparing client headers and the cached copy,
#   7. a boundary swap between the cache and the response-header layer,
#   8. ordinary routes that never configured the new rule keeping their
#      historical behaviour.
#
# Run with the locked task environment (only rack + the local rack-contrib
# files are required):
#
#   sh .feedback/ruby-env.sh ruby examples/header_propagation_gateway_demo.rb
#
# The process exits non-zero if any invariant assertion fails.

require 'rack'
require 'rack/mock'

LIB_DIR = File.expand_path('../lib', __dir__)
$LOAD_PATH.unshift(LIB_DIR)

require 'rack/contrib/header_propagation'
require 'rack/contrib/representation_cache'
require 'rack/contrib/response_headers'
require 'rack/contrib/lazy_conditional_get'

REP_PATH = '/representations/42'
BUMP_PATH = '/admin/representations/42/bump'
FIXED_LAST_MODIFIED = 'Wed, 02 Dec 2026 10:00:00 GMT'
DUP_HEADER = 'x-rep-dup'
DUP_VALUES = ['dup-one', 'dup-two'].freeze
VARY_VALUES = ['Accept', 'Accept-Encoding'].freeze
ETAG_V1 = %("#{REP_PATH}-v1").freeze
ETAG_V2 = %("#{REP_PATH}-v2").freeze

# The gateway declares exactly which final headers propagate with the
# business representation. The business version header is part of the
# contract, as are the validators and the representation's original
# duplicate headers.
POLICY = Rack::HeaderPropagation::Policy.new(
  %w[etag last-modified cache-control vary x-biz-version x-rep-dup]
).freeze

# ---------------------------------------------------------------------------
# Tiny assertion/reporting harness (no minitest dependency: the locked
# feedback bundle only ships rack).
# ---------------------------------------------------------------------------
module Evidence
  module_function

  @checks = 0
  @failures = 0

  def heading(title)
    puts
    puts '=' * 88
    puts title
    puts '=' * 88
  end

  def step(title)
    puts
    puts "-- #{title}"
  end

  def check(condition, label)
    @checks += 1
    if condition
      puts "  [PASS] #{label}"
    else
      @failures += 1
      puts "  [FAIL] #{label}"
    end
  end

  def finish!
    puts
    puts '-' * 88
    puts "TOTAL: #{@checks} checks, #{@failures} failures"
    if @failures.zero?
      puts 'ALL GATEWAY HEADER-PROPAGATION CHECKS PASSED'
      exit 0
    else
      puts 'GATEWAY HEADER-PROPAGATION CHECKS FAILED'
      exit 1
    end
  end
end

def wire_lines(headers)
  headers.each_with_object([]) do |(key, value), lines|
    Array(value).each { |single| lines << "    #{key}: #{single}" }
  end
end

def print_response(title, response)
  puts "  #{title} => HTTP #{response.status}"
  wire_lines(response.headers).each { |line| puts line }
  puts "    body: #{response.body.inspect}"
end

def header_view(headers, policy = POLICY)
  policy.snapshot_view(headers)
end

# ---------------------------------------------------------------------------
# The business origin: a versioned representation that already carries
# duplicate headers, plus a write endpoint that advances the version.
# ---------------------------------------------------------------------------
class BusinessRepresentation
  attr_reader :version, :calls

  def initialize
    @version = 'v1'
    @calls = []
    @bump_callbacks = []
  end

  def on_bump(&callback)
    @bump_callbacks << callback
  end

  def bump!
    @version = 'v2'
    @bump_callbacks.each(&:call)
  end

  def etag
    %("#{REP_PATH}-#{@version}")
  end

  def call(env)
    @calls << [env['REQUEST_METHOD'], env['PATH_INFO']]

    case env['PATH_INFO']
    when REP_PATH
      representation_response
    when BUMP_PATH
      bump!
      [200,
       { 'content-type' => 'application/json', 'x-bump-version' => @version },
       ["{\"bumped\":true,\"version\":\"#{@version}\"}"]]
    else
      [404, { 'content-type' => 'text/plain' }, ['not found']]
    end
  end

  private

  def representation_response
    body = "{\"id\":42,\"version\":\"#{@version}\",\"sha\":\"#{@version}-payload\"}"

    # NOTE: x-rep-dup and vary are the representation's OWN original
    # duplicate headers. Rack represents duplicate header lines as an Array
    # of String values; they must survive caching and 304 projection.
    headers = {
      'content-type' => 'application/json; charset=utf-8',
      'etag' => etag,
      'cache-control' => 'public, max-age=60',
      'vary' => VARY_VALUES.dup,
      DUP_HEADER => DUP_VALUES.dup,
      # Opts Rack::LazyConditionalGet into stamping its shared
      # Last-Modified value onto this representation.
      'rack-lazy-conditional-get' => 'yes'
    }

    [200, headers, [body]]
  end
end

# ---------------------------------------------------------------------------
# Gateway construction.
#
# order:
#   :canonical  Cache -> LazyConditionalGet -> ResponseHeaders -> App
#               (the header configuration is inside the conditional layer,
#                so a Lazy early-304 bypasses the header block; the cache
#                projection restores the declared final headers)
#   :swapped    Cache -> ResponseHeaders -> LazyConditionalGet -> App
#               (the two inner layers are exchanged; the header block also
#                runs on the short-circuited 304)
#   :headers_outside_cache
#               ResponseHeaders -> RepresentationCache -> LazyConditionalGet -> App
#               (the cache/header boundary swap)
# ---------------------------------------------------------------------------
def build_world(order)
  business = BusinessRepresentation.new
  cache_store = {}
  conditional_cache = {}
  counts = { header_config_runs: 0 }

  header_block = lambda do |headers|
    counts[:header_config_runs] += 1
    headers['x-biz-version'] = business.version
  end

  case order
  when :canonical
    header_layer = Rack::ResponseHeaders.new(business, &header_block)
    conditional_stack = Rack::LazyConditionalGet.new(header_layer, conditional_cache)
    cache_layer = Rack::RepresentationCache.new(
      conditional_stack, cache_store, policy: POLICY
    ) do |env|
      env['PATH_INFO'].to_s
    end
    gateway = cache_layer
  when :swapped
    conditional_stack = Rack::LazyConditionalGet.new(business, conditional_cache)
    header_layer = Rack::ResponseHeaders.new(conditional_stack, &header_block)
    cache_layer = Rack::RepresentationCache.new(
      header_layer, cache_store, policy: POLICY
    ) do |env|
      env['PATH_INFO'].to_s
    end
    gateway = cache_layer
  when :headers_outside_cache
    conditional_stack = Rack::LazyConditionalGet.new(business, conditional_cache)
    cache_layer = Rack::RepresentationCache.new(
      conditional_stack, cache_store, policy: POLICY
    ) do |env|
      env['PATH_INFO'].to_s
    end
    header_layer = Rack::ResponseHeaders.new(cache_layer, &header_block)
    gateway = header_layer
  else
    raise ArgumentError, "unknown order #{order.inspect}"
  end

  # Deterministic conditional stamp for the pre-update observations.
  conditional_cache[Rack::LazyConditionalGet::KEY] = FIXED_LAST_MODIFIED
  business.on_bump { cache_layer.invalidate(REP_PATH) }

  {
    order: order,
    gateway: gateway,
    mock: Rack::MockRequest.new(gateway),
    business: business,
    cache_store: cache_store,
    conditional_cache: conditional_cache,
    cache_layer: cache_layer,
    counts: counts
  }
end

def get(world, path, extra_headers = {})
  before = world[:counts][:header_config_runs]
  response = world[:mock].get(path, { lint: true }.merge(extra_headers))
  response.instance_variable_set(:@header_block_delta, world[:counts][:header_config_runs] - before)
  response
end

def post(world, path)
  world[:mock].post(path, lint: true)
end

def snapshot_of(world)
  world[:cache_store][REP_PATH]
end

# Run the four required outcomes (+ the ETag 304 + post-update revalidation)
# against one world and return the observations used for cross-order checks.
def run_core_sequence(world, label)
  Evidence.heading("场景序列：#{label}（中间件顺序 #{world[:order]}）")
  observations = {}

  # 1) Normal 200 -----------------------------------------------------------
  r1 = get(world, REP_PATH)
  observations[:r1] = r1
  Evidence.step('① 正常 200：首次回源，应用生成表示')
  print_response('首次 GET', r1)
  stamp = world[:conditional_cache][Rack::LazyConditionalGet::KEY]
  snap1 = snapshot_of(world)

  Evidence.check(r1.status == 200, '① 首次请求返回 200')
  Evidence.check(r1.headers['x-biz-version'] == 'v1', '① 完整响应带业务版本头 x-biz-version=v1')
  Evidence.check(r1.headers['etag'] == ETAG_V1, '① ETag 与 v1 表示一致')
  Evidence.check(r1.headers['last-modified'] == stamp && stamp == FIXED_LAST_MODIFIED, '① Last-Modified 取自条件层缓存戳')
  Evidence.check(Array(r1.headers[DUP_HEADER]) == DUP_VALUES, '① 表示原有的重复头 x-rep-dup 两个值都保留')
  Evidence.check(Array(r1.headers['vary']) == VARY_VALUES, '① 重复头 vary 的两个值都保留')
  Evidence.check(world[:business].calls.size == 1, '① 应用恰好执行 1 次')
  Evidence.check(snap1.is_a?(Rack::HeaderPropagation::Snapshot), '① 进入缓存的是表示快照（含最终头）')
  Evidence.check(snap1.headers['x-biz-version'] == 'v1', '① 缓存副本记录业务版本 v1')
  Evidence.check(Array(snap1.headers[DUP_HEADER]) == DUP_VALUES, '① 缓存副本保留重复头数组')

  # 2) Cache hit ------------------------------------------------------------
  r2 = get(world, REP_PATH)
  observations[:r2] = r2
  Evidence.step('② 缓存命中：直接回放缓存副本，应用不执行')
  print_response('第二次 GET（无条件头）', r2)

  Evidence.check(r2.status == 200, '② 缓存命中返回 200')
  Evidence.check(world[:cache_layer].hits == 1, '② 缓存层计数 hits=1')
  Evidence.check(world[:business].calls.size == 1, '② 缓存命中后应用完全没有再执行')
  Evidence.check(r2.headers['x-biz-version'] == 'v1', '② 命中响应的业务版本仍是 v1')
  Evidence.check(Array(r2.headers[DUP_HEADER]) == DUP_VALUES, '② 命中响应保留重复头两个值')
  Evidence.check(header_view(r2.headers) == header_view(r1.headers), '② 命中响应的声明头与首次 200 一致')

  # 3) 304 terminated by the conditional check (Lazy early short-circuit) --
  r3 = get(world, REP_PATH, 'HTTP_IF_MODIFIED_SINCE' => stamp)
  observations[:r3] = r3
  Evidence.step('③ 终止于条件检查的 304：If-Modified-Since 命中 LazyConditionalGet 提前返回')
  print_response('第三次 GET（If-Modified-Since）', r3)
  snap3 = snapshot_of(world)

  Evidence.check(r3.status == 304, '③ 条件检查终止为 304')
  Evidence.check(world[:business].calls.size == 1, '③ 短路 304 没有执行应用（仍为 1 次）')
  puts "  ③ 本次 304 经过响应头配置层的次数: #{r3.instance_variable_get(:@header_block_delta)}"
  Evidence.check(r3.headers['x-biz-version'] == 'v1', '③ 304 的业务版本与缓存副本同为 v1')
  Evidence.check(r3.headers['etag'] == ETAG_V1, '③ 304 带回同一表示的 ETag')
  Evidence.check(r3.headers['last-modified'] == FIXED_LAST_MODIFIED, '③ 304 的 Last-Modified 与旧完整响应一致')
  Evidence.check(Array(r3.headers[DUP_HEADER]) == DUP_VALUES, '③ 304 保留原有重复头的两个值')
  Evidence.check(Array(r3.headers['vary']) == VARY_VALUES, '③ 304 保留 vary 重复值')
  Evidence.check(r3.headers['content-type'].nil? && r3.headers['content-length'].nil?, '③ 304 不含实体 framing 头')
  Evidence.check(header_view(r3.headers) == POLICY.snapshot_view(snap3.headers), '③ 304 的全部声明头与缓存副本严格一致')
  Evidence.check(world[:cache_layer].reconciliations == 1, '③ 缓存层用声明策略对 304 做了 1 次投影对账')

  # 3b) App-participating 304 via ETag / If-None-Match ----------------------
  r3b = get(world, REP_PATH, 'HTTP_IF_NONE_MATCH' => ETAG_V1)
  observations[:r3b] = r3b
  Evidence.step('③b 应用参与的 304：If-None-Match 经 ConditionalGet 把 200 转为 304')
  print_response('带 If-None-Match 的 GET', r3b)

  Evidence.check(r3b.status == 304, '③b ETag 条件匹配返回 304')
  Evidence.check(world[:business].calls.size == 2, '③b 该路径应用参与执行（计数增至 2）')
  Evidence.check(r3b.headers['x-biz-version'] == 'v1', '③b 应用参与的 304 同样标记 v1')
  Evidence.check(Array(r3b.headers[DUP_HEADER]) == DUP_VALUES, '③b 应用参与的 304 保留重复头')
  Evidence.check(header_view(r3b.headers) == POLICY.snapshot_view(snapshot_of(world).headers),
                 '③b 应用参与的 304 与缓存副本声明头一致')

  # 4) Version update through the real write endpoint -----------------------
  rp = post(world, BUMP_PATH)
  Evidence.step('④a 业务更新：POST 写入推进版本并触发缓存失效')
  print_response('POST /admin/.../bump', rp)

  Evidence.check(rp.status == 200, '④a 更新写入返回 200')
  Evidence.check(world[:business].version == 'v2', '④a 业务版本已推进到 v2')
  Evidence.check(snapshot_of(world).nil?, '④a 更新后旧 v1 缓存副本已失效')

  r4 = get(world, REP_PATH)
  observations[:r4] = r4
  Evidence.step('④b 更新版本后的正常 200：缓存未命中，回源得到 v2 表示')
  print_response('更新后首次 GET', r4)
  snap4 = snapshot_of(world)

  Evidence.check(r4.status == 200, '④b 更新后请求返回 200')
  Evidence.check(r4.headers['x-biz-version'] == 'v2', '④b 新完整响应的业务版本头为 v2')
  Evidence.check(Array(r4.headers['x-biz-version']) == ['v2'], '④b x-biz-version 只有一个 v2 值')
  Evidence.check(!Array(r4.headers['x-biz-version']).include?('v1'), '④b 更新后的 200 不带旧版本头 v1')
  Evidence.check(r4.headers['etag'] == ETAG_V2, '④b 新 ETag 为 v2')
  Evidence.check(r4.body.include?('"version":"v2"'), '④b 响应体是 v2 表示')
  Evidence.check(Array(r4.headers[DUP_HEADER]) == DUP_VALUES, '④b 表示原有的重复头在新版本中仍保留原语义')
  Evidence.check(snap4.headers['x-biz-version'] == 'v2', '④b 进入缓存的新副本标记 v2')
  Evidence.check(header_view(r4.headers) == POLICY.snapshot_view(snap4.headers), '④b 新 200 与新缓存副本一致')

  # 5) Revalidate the updated representation --------------------------------
  stamp2 = world[:conditional_cache][Rack::LazyConditionalGet::KEY]
  r5 = get(world, REP_PATH, 'HTTP_IF_MODIFIED_SINCE' => stamp2)
  observations[:r5] = r5
  Evidence.step('⑤ 更新后再验证：v2 表示的 304 与新缓存副本一致')
  print_response('更新后带 If-Modified-Since 的 GET', r5)

  Evidence.check(r5.status == 304, '⑤ v2 再验证返回 304')
  Evidence.check(r5.headers['x-biz-version'] == 'v2', '⑤ v2 的 304 标记同一新版本')
  Evidence.check(Array(r5.headers[DUP_HEADER]) == DUP_VALUES, '⑤ v2 的 304 保留重复头')
  Evidence.check(header_view(r5.headers) == POLICY.snapshot_view(snap4.headers), '⑤ v2 的 304 与 v2 缓存副本严格一致')

  { observations: observations, header_deltas: observations.transform_values { |r| r.instance_variable_get(:@header_block_delta) },
    cache_views: { r1: POLICY.snapshot_view(snap1.headers), r4: POLICY.snapshot_view(snap4.headers) },
    header_runs_total: world[:counts][:header_config_runs],
    app_calls: world[:business].calls.size,
    cache_counters: [world[:cache_layer].hits, world[:cache_layer].misses, world[:cache_layer].reconciliations] }
end

# ---------------------------------------------------------------------------
# Main verification flow
# ---------------------------------------------------------------------------
Evidence.heading('Rack 网关业务版本头传播与 304/缓存一致性验证（真实 Rack 调用）')
puts "Ruby #{RUBY_VERSION} / Rack #{Rack.release}"
puts "声明的传播头: #{POLICY.names.join(', ')}"

canonical = build_world(:canonical)
result_canonical = run_core_sequence(canonical, '顺序一：缓存 → 条件检查 → 响应头配置（响应头配置在条件检查内侧，短路 304 会跳过它）')

swapped = build_world(:swapped)
result_swapped = run_core_sequence(swapped, '顺序二：缓存 → 响应头配置 → 条件检查（交换条件检查与响应头配置两层）')

# Cross-order comparison of client-visible declared headers -----------------
Evidence.heading('交换两层中间件后的横向核对：客户端看到的头')
%i[r1 r2 r3 r3b r4 r5].each do |step|
  left = header_view(result_canonical[:observations][step].headers)
  right = header_view(result_swapped[:observations][step].headers)
  Evidence.check(left == right,
                "步骤 #{step}：两种顺序客户端声明头一致 #{left.inspect}")
end

puts
puts '各步骤响应头配置层实际执行次数（每次请求的增量）:'
%i[r1 r2 r3 r3b r4 r5].each do |step|
  puts "  #{step}: 顺序一 +#{result_canonical[:header_deltas][step]}，" \
       "顺序二 +#{result_swapped[:header_deltas][step]}"
end
Evidence.check(result_canonical[:header_deltas][:r3] == 0,
               '顺序一下短路 304 不经过响应头配置层（应用写头路径不运行）')
Evidence.check(result_swapped[:header_deltas][:r3] == 1,
               '顺序二下响应头配置层在短路 304 上仍执行一次')
Evidence.check(result_canonical[:header_runs_total] < result_swapped[:header_runs_total],
               '两种顺序的头配置执行次数差异符合层级嵌套语义')

# Cross-order comparison of the copy entering the cache --------------------
Evidence.heading('交换两层中间件后的横向核对：进入缓存的副本')
puts '顺序一首个缓存副本的传播头视图:'
puts "  #{result_canonical[:cache_views][:r1].inspect}"
puts '顺序二首个缓存副本的传播头视图:'
puts "  #{result_swapped[:cache_views][:r1].inspect}"
Evidence.check(result_canonical[:cache_views][:r1] == result_swapped[:cache_views][:r1],
               '两种顺序写入缓存的副本声明头完全相同（含 x-biz-version 与重复头数组）')
puts "  顺序一缓存计数 [hits, misses, reconciliations] = #{result_canonical[:cache_counters].inspect}"
puts "  顺序二缓存计数 [hits, misses, reconciliations] = #{result_swapped[:cache_counters].inspect}"
Evidence.check(result_canonical[:cache_counters] == [1, 2, 3] && result_swapped[:cache_counters] == [1, 2, 3],
               '两种顺序缓存计数一致：1 次命中、2 次回源、3 次 304 投影对账')

# Boundary swap: cache layer <-> response-header layer ----------------------
Evidence.heading('边界顺序核对：交换缓存层与响应头配置层（ResponseHeaders 位于缓存外侧）')
boundary = build_world(:headers_outside_cache)
b_mock = boundary[:mock]
b1 = b_mock.get(REP_PATH, lint: true)
b_snap = snapshot_of(boundary)
Evidence.step('缓存/头边界交换后的首次 200 与缓存副本')
print_response('首次 GET', b1)
puts '  进入缓存的完整副本头:'
wire_lines(b_snap.headers).each { |line| puts line }

Evidence.check(b1.status == 200 && b1.headers['x-biz-version'] == 'v1',
               '外侧响应头配置仍给客户端 200 加上 v1 业务版本头')
Evidence.check(Array(b1.headers[DUP_HEADER]) == DUP_VALUES, '客户端 200 的重复头完整')
Evidence.check(b_snap.headers['x-biz-version'].nil?,
               '当响应头配置在缓存外侧时，网关后加的版本头不进入缓存副本（顺序边界的真实差异，已显式观测）')
Evidence.check(Array(b_snap.headers[DUP_HEADER]) == DUP_VALUES, '缓存副本仍完整保存表示原有的重复头')

b2 = b_mock.get(REP_PATH, lint: true)
Evidence.check(b2.status == 200 && boundary[:cache_layer].hits == 1 && boundary[:business].calls.size == 1,
               '边界顺序下缓存命中同样不执行应用')
Evidence.check(b2.headers['x-biz-version'] == 'v1' && Array(b2.headers[DUP_HEADER]) == DUP_VALUES,
               '缓存命中经外侧头配置后客户端头仍正确')

b3 = b_mock.get(REP_PATH, lint: true,
                'HTTP_IF_MODIFIED_SINCE' => boundary[:conditional_cache][Rack::LazyConditionalGet::KEY])
print_response('条件 304', b3)
Evidence.check(b3.status == 304, '边界顺序下条件检查仍返回 304')
Evidence.check(b3.headers['x-biz-version'] == 'v1', '边界顺序下客户端 304 的业务版本仍与当前表示世代一致')
Evidence.check(Array(b3.headers[DUP_HEADER]) == DUP_VALUES && b3.headers['etag'] == ETAG_V1,
               '缓存投影把副本中的 ETag 与重复头补齐到 304')

# Ordinary routes without the new rule keep legacy behaviour ---------------
Evidence.heading('普通路由：从未配置传播规则时保持既有行为')

legacy_app = lambda do |_env|
  [200,
   { 'content-type' => 'text/plain',
     'etag' => '"legacy-1"',
     DUP_HEADER => ['legacy-a', 'legacy-b'],
     'rack-lazy-conditional-get' => 'yes' },
   ['legacy representation']]
end
legacy_cache = {}
legacy_stack = Rack::LazyConditionalGet.new(legacy_app, legacy_cache)
legacy_mock = Rack::MockRequest.new(legacy_stack)

l1 = legacy_mock.get('/plain', lint: true)
legacy_stamp = legacy_cache[Rack::LazyConditionalGet::KEY]
Evidence.step('未配置新规则的 stock Rack::LazyConditionalGet：完整 200')
print_response('普通路由首次 GET', l1)
Evidence.check(l1.status == 200 && l1.headers['last-modified'] == legacy_stamp,
               '既有 LazyConditionalGet 行为不变（仍加盖全局 Last-Modified）')
Evidence.check(Array(l1.headers[DUP_HEADER]) == ['legacy-a', 'legacy-b'], '普通路由自身的重复头照常输出')

l2 = legacy_mock.get('/plain', lint: true, 'HTTP_IF_MODIFIED_SINCE' => legacy_stamp)
Evidence.step('同一普通路由的条件 304（历史行为：短路 304 只带 Last-Modified）')
print_response('普通路由条件 GET', l2)
Evidence.check(l2.status == 304, '普通路由条件命中仍返回 304')
Evidence.check(l2.headers['last-modified'] == legacy_stamp, '历史 304 仍回显 If-Modified-Since 时间戳')
Evidence.check(l2.headers['etag'].nil? && l2.headers[DUP_HEADER].nil? && l2.headers['x-biz-version'].nil?,
               '未配置传播规则时，短路 304 不会被注入声明头（新规则完全可选、不改变旧路由）')

plain_app = lambda { |_env| [200, { 'content-type' => 'text/plain', 'x-origin' => 'kept' }, ['ok']] }
plain_stack = Rack::ResponseHeaders.new(plain_app) do |headers|
  headers['x-gateway-rule'] = 'applied'
end
p1 = Rack::MockRequest.new(plain_stack).get('/plain-headers', lint: true)
Evidence.check(p1.status == 200 && p1.headers['x-origin'] == 'kept' && p1.headers['x-gateway-rule'] == 'applied',
               '仅使用 Rack::ResponseHeaders 的普通路由行为不变（原头保留、配置头追加）')

Evidence.finish!
