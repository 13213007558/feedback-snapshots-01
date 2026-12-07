#!/usr/bin/env ruby
# frozen_string_literal: true

# 代理资产目录分类规则更换 —— 审批复用离线核对原型
#
# 仅依赖 Ruby 标准库：IPAddr（地址族/掩码/库可确认范围）、json、optparse、digest。
# 核心纪律：
#   1) 地址族、有效掩码、IPAddr 能确认的区间分别留证；
#   2) IPv4-mapped IPv6（::ffff:a.b.c.d）原生族是 IPv6，IPAddr#include? 不跨族；
#      只有策略条款 explicitly_equates_families=true 时才投影到嵌入 IPv4 参与迁移；
#   3) 新旧规则覆盖用区间集合代数（并/交/差），规则书写顺序不影响结果；
#   4) 输出可重算区间（整数端点 + 点分端点 + 最小 CIDR 分解）与分桶判定；
#   5) OrderCheck 交换/洗牌规则与资产行顺序后，规范化报告摘要必须一致。

require "ipaddr"
require "json"
require "optparse"
require "digest"
require "fileutils"
require "socket"

module ProxyMigration
  VERSION = "1.0.0"

  VERDICT_LABELS = {
    "carry_over" => "可沿用：旧许可仍覆盖，且落在新规则有效覆盖内（地址族策略放行）",
    "re_review" => "范围变化必须重审：旧许可覆盖，但新规则已排除或未纳入",
    "family_insufficient" => "地址族证据不足：IPv4-mapped IPv6 未获策略明确视作同一地址族",
    "no_existing_approval" => "无旧许可覆盖：不属于审批迁移，需另行申请",
    "invalid_input" => "输入无效：地址或掩码无法被 IPAddr 确认，需先修正数据"
  }.freeze

  FAMILY_BITS = { "ipv4" => 32, "ipv6" => 128 }.freeze

  METHODOLOGY = [
    "每个原始输入先用 Ruby IPAddr 解析，分别记录地址族（ipv4/ipv6）、前缀长度、掩码有效性、库确认的网络/广播整数区间，并用 IPAddr#include? 做端点自检；非法掩码原样留错。",
    "IPAddr#include? 要求双方 family 相同；IPv4-mapped IPv6（::ffff:a.b.c.d）被库判为 IPv6，库本身不会把它与 IPv4 网段做包含判断（实测返回 false）。",
    "映射地址是否投影为嵌入 IPv4 完全由批准策略的显式条款布尔闸门决定；未明确等同一律判为“地址族证据不足”，只给数值推演，不作迁移结论。",
    "新规则实际覆盖按集合语义计算：有效覆盖 = 全部 include 区间之并 − 全部 exclude 区间之并；规则列表顺序不赋予优先级。",
    "放行族内对每个资产/许可做三向分区：可沿用 = 区间 ∩ 旧许可并 ∩ 新有效覆盖；必须重审 = 区间 ∩ 旧许可并 − 新有效覆盖（再分“新规则排除”与“新规则未纳入”）；无旧许可 = 区间 − 旧许可并。",
    "区间以 [start_int, end_int] 规范化后求交/并/差，并贪心分解为最小 CIDR；报告同时给出点分端点、整数端点、地址数与 CIDR 列表，可用 IPAddr 重新解析复算。",
    "所有输出集合按 ID/起点排序；OrderCheck 对规则、资产、许可做反转与固定种子洗牌，规范化 JSON 的 SHA256 必须完全一致。"
  ].freeze

  module Intervals
    module_function

    def normalize(intervals)
      merged = []
      intervals.compact
               .map { |lo, hi| [lo.to_i, hi.to_i] }
               .reject { |lo, hi| lo > hi }
               .sort_by { |lo, _hi| lo }
               .each do |lo, hi|
        if merged.empty? || lo > merged.last[1] + 1
          merged << [lo, hi]
        elsif hi > merged.last[1]
          merged.last[1] = hi
        end
      end
      merged
    end

    def intersect(left, right)
      result = []
      i = 0
      j = 0
      while i < left.size && j < right.size
        lo = [left[i][0], right[j][0]].max
        hi = [left[i][1], right[j][1]].min
        result << [lo, hi] if lo <= hi
        if left[i][1] < right[j][1]
          i += 1
        else
          j += 1
        end
      end
      normalize(result)
    end

    def subtract(left, right)
      result = []
      left.each do |lo, hi|
        cursor = lo
        right.each do |blo, bhi|
          next if bhi < cursor
          break if blo > hi
          result << [cursor, blo - 1] if blo > cursor
          cursor = [cursor, bhi + 1].max
          break if cursor > hi
        end
        result << [cursor, hi] if cursor <= hi
      end
      normalize(result)
    end

    def count(set)
      set.sum { |lo, hi| hi - lo + 1 }
    end

    def contains?(set, value)
      set.any? { |lo, hi| value >= lo && value <= hi }
    end
  end

  module CIDR
    module_function

    def af_const(family)
      family == "ipv4" ? Socket::AF_INET : Socket::AF_INET6
    end

    def format_addr(int, family)
      IPAddr.new(int, af_const(family)).to_s
    end

    # 把闭区间 [lo, hi] 贪心分解为对齐的 CIDR 块，返回 [[block_start_int, prefix], ...]
    def blocks(lo, hi, family)
      bits = FAMILY_BITS[family]
      result = []
      cursor = lo
      while cursor <= hi
        trailing_zeros = cursor.zero? ? bits : (cursor & -cursor).bit_length - 1
        exponent = [bits, trailing_zeros].min
        exponent -= 1 while exponent > 0 && cursor + (1 << exponent) - 1 > hi
        prefix = bits - exponent
        result << [cursor, prefix]
        cursor += 1 << exponent
      end
      result
    end

    def cidr_strings(set, family)
      set.flat_map { |lo, hi| blocks(lo, hi, family) }
         .map { |block_lo, prefix| "#{format_addr(block_lo, family)}/#{prefix}" }
    end

    def range_entries(set, family)
      set.map do |lo, hi|
        {
          "start_int" => lo,
          "end_int" => hi,
          "start" => format_addr(lo, family),
          "end" => format_addr(hi, family),
          "address_count" => hi - lo + 1,
          "cidrs" => blocks(lo, hi, family).map { |block_lo, prefix| "#{format_addr(block_lo, family)}/#{prefix}" }
        }
      end
    end
  end

  module Canonical
    module_function

    def canonicalize(obj)
      case obj
      when Hash
        obj.keys.sort.each_with_object({}) do |key, hash|
          hash[key.to_s] = canonicalize(obj[key])
        end
      when Array
        obj.map { |item| canonicalize(item) }
      else
        obj
      end
    end

    def json(obj)
      JSON.generate(canonicalize(obj))
    end

    def digest(obj)
      Digest::SHA256.hexdigest(json(obj))
    end
  end

  # 用 IPAddr 解析并留下库能确认的全部证据；输出纯 JSON 可序列化哈希。
  class Parser
    attr_reader :cache, :loaded_from

    def initialize
      @cache = {}
      @loaded_from = $LOADED_FEATURES.grep(/ipaddr\.rb/).first
    end

    def parse(raw)
      return @cache[raw] if @cache.key?(raw)
      @cache[raw] = parse_uncached(raw)
    end

    private

    def parse_uncached(raw)
      evidence = {
        "raw" => raw,
        "parse_ok" => false,
        "library" => { "name" => "Ruby IPAddr", "version" => IPAddr::VERSION, "loaded_from" => @loaded_from }
      }

      ip =
        begin
          IPAddr.new(raw)
        rescue StandardError => error
          evidence["error"] = { "class" => error.class.name, "message" => error.message }
          evidence["mask_valid"] = false
          return evidence
        end

      family = ip.ipv4? ? "ipv4" : "ipv6"
      bits = FAMILY_BITS[family]
      max_int = (1 << bits) - 1
      prefix = ip.prefix
      mask = prefix.zero? ? 0 : (max_int << (bits - prefix)) & max_int
      lo = ip.to_i & mask
      hi = lo | (max_int ^ mask)
      af = CIDR.af_const(family)

      checks = {
        "ipaddr_include_network" => ip.include?(IPAddr.new(lo, af)),
        "ipaddr_include_broadcast" => ip.include?(IPAddr.new(hi, af)),
        "ipaddr_exclude_before_network" => lo.zero? ? nil : !ip.include?(IPAddr.new(lo - 1, af)),
        "ipaddr_exclude_after_broadcast" => hi == max_int ? nil : !ip.include?(IPAddr.new(hi + 1, af))
      }

      evidence.merge!(
        "parse_ok" => true,
        "address_family" => family,
        "mask_valid" => true,
        "family_evidence" => {
          "ipaddr_ipv4_question" => ip.ipv4?,
          "ipaddr_ipv6_question" => ip.ipv6?,
          "family_constant" => "#{family == 'ipv4' ? 'Socket::AF_INET' : 'Socket::AF_INET6'}=#{af}",
          "ipaddr_inspect" => ip.inspect,
          "canonical_address" => ip.to_s
        },
        "mask_evidence" => {
          "supplied_prefix_text" => raw.include?("/") ? raw.split("/", 2)[1] : nil,
          "prefix_length" => prefix,
          "valid_prefix_range" => family == "ipv4" ? "0..32" : "0..128",
          "netmask" => ip.netmask
        },
        "library_confirmed_range" => {
          "network" => CIDR.format_addr(lo, family),
          "broadcast" => CIDR.format_addr(hi, family),
          "network_int" => lo,
          "broadcast_int" => hi,
          "canonical_cidr" => "#{CIDR.format_addr(lo, family)}/#{prefix}",
          "interval" => [lo, hi],
          "ipaddr_include_checks" => checks
        },
        "intervals" => [[lo, hi]],
        "cidrs" => ["#{CIDR.format_addr(lo, family)}/#{prefix}"]
      )

      if ip.respond_to?(:ipv4_mapped?) && ip.ipv4_mapped?
        native = ip.native
        evidence["ipv4_mapped_evidence"] = {
          "is_ipv4_mapped_ipv6" => true,
          "mapping_prefix" => "::ffff:0:0/96",
          "embedded_ipv4" => native.to_s,
          "embedded_ipv4_int" => native.to_i,
          "embedded_prefix_length" => [prefix - 96, 0].max,
          "ipaddr_native_family" => "ipv4"
        }
      else
        evidence["ipv4_mapped_evidence"] = { "is_ipv4_mapped_ipv6" => false }
      end

      evidence
    end
  end

  class Engine
    def initialize(scenario)
      @scenario = scenario
      @parser = Parser.new
      @rule_entries = scenario["new_rules"].map { |rule| { item: rule, evidence: @parser.parse(rule["cidr"]) } }
      @license_entries = scenario["old_licenses"].map { |license| { item: license, evidence: @parser.parse(license["cidr"]) } }
      @coverage = build_coverage
      @old_union = build_old_union
    end

    def evaluate(policy_key = "active")
      policy = @scenario["policy"].fetch(policy_key)
      findings = @scenario["assets"].sort_by { |asset| asset["id"] }.map { |asset| evaluate_asset(asset, policy) }
      ledger = @license_entries.sort_by { |entry| entry[:item]["id"] }.map { |entry| build_ledger(entry) }

      {
        "prototype" => {
          "name" => "proxy-asset-approval-migration-offline-check",
          "version" => VERSION,
          "ruby_version" => RUBY_VERSION,
          "ipaddr_version" => IPAddr::VERSION,
          "ipaddr_loaded_from" => @parser.loaded_from
        },
        "scenario_id" => @scenario["scenario_id"],
        "title" => @scenario["title"],
        "evaluation_policy_key" => policy_key,
        "policy" => policy,
        "methodology" => METHODOLOGY,
        "evidence_index" => @parser.cache,
        "coverage_evidence" => coverage_report,
        "old_license_ledger" => ledger,
        "asset_findings" => findings,
        "verdict_rollup" => build_rollup(findings, ledger)
      }
    end

    private

    def build_coverage
      coverage = {}
      FAMILY_BITS.each_key do |family|
        include_intervals = []
        exclude_intervals = []
        @rule_entries.each do |entry|
          evidence = entry[:evidence]
          next unless evidence["parse_ok"] && evidence["address_family"] == family
          target = entry[:item]["action"] == "include" ? include_intervals : exclude_intervals
          target.concat(evidence["intervals"])
        end
        include_set = Intervals.normalize(include_intervals)
        exclude_set = Intervals.normalize(exclude_intervals)
        coverage[family] = {
          "include" => include_set,
          "exclude" => exclude_set,
          "effective" => Intervals.subtract(include_set, exclude_set)
        }
      end
      coverage
    end

    def build_old_union
      union = {}
      FAMILY_BITS.each_key do |family|
        intervals = []
        @license_entries.each do |entry|
          evidence = entry[:evidence]
          intervals.concat(evidence["intervals"]) if evidence["parse_ok"] && evidence["address_family"] == family
        end
        union[family] = Intervals.normalize(intervals)
      end
      union
    end

    def coverage_report
      {
        "rules" => @rule_entries.map do |entry|
          rule = entry[:item]
          evidence = entry[:evidence]
          {
            "rule_id" => rule["id"],
            "action" => rule["action"],
            "category" => rule["category"],
            "reason" => rule["reason"],
            "input_evidence" => evidence,
            "confirmed_ranges" => evidence["parse_ok"] ? CIDR.range_entries(evidence["intervals"], evidence["address_family"]) : []
          }
        end.sort_by { |row| row["rule_id"] },
        "aggregate_by_family" => FAMILY_BITS.keys.map do |family|
          coverage = @coverage[family]
          {
            "address_family" => family,
            "include_ranges" => CIDR.range_entries(coverage["include"], family),
            "exclude_ranges" => CIDR.range_entries(coverage["exclude"], family),
            "effective_ranges" => CIDR.range_entries(coverage["effective"], family),
            "include_address_count" => Intervals.count(coverage["include"]),
            "exclude_address_count" => Intervals.count(coverage["exclude"]),
            "effective_address_count" => Intervals.count(coverage["effective"])
          }
        end
      }
    end

    def rule_entries(action, family)
      @rule_entries.select do |entry|
        entry[:item]["action"] == action &&
          entry[:evidence]["parse_ok"] &&
          entry[:evidence]["address_family"] == family
      end
    end

    def license_entries(family)
      @license_entries.select do |entry|
        entry[:evidence]["parse_ok"] && entry[:evidence]["address_family"] == family
      end
    end

    def intersecting_license_ids(set, family)
      license_entries(family)
        .select { |entry| Intervals.intersect(set, entry[:evidence]["intervals"]).any? }
        .map { |entry| entry[:item]["id"] }
        .sort
    end

    def intersecting_rule_ids(action, set, family)
      rule_entries(action, family)
        .select { |entry| Intervals.intersect(set, entry[:evidence]["intervals"]).any? }
        .map { |entry| entry[:item]["id"] }
        .sort
    end

    def reasons_for(verdict, cause, set, family)
      license_ids = intersecting_license_ids(set, family)
      include_ids = intersecting_rule_ids("include", set, family)
      exclude_ids = intersecting_rule_ids("exclude", set, family)
      codes = []
      text = ""

      case verdict
      when "carry_over"
        codes << "FAMILY_MATCHED:#{family}"
        codes.concat(license_ids.map { |id| "OLD_LICENSE:#{id}" })
        codes.concat(include_ids.map { |id| "NEW_RULE_INCLUDE:#{id}" })
        codes.concat(exclude_ids.map { |id| "NEW_RULE_EXCLUDE:#{id}" })
        text = +"在 #{family} 地址族比较空间内："
        text << (license_ids.empty? ? "未命中旧许可（异常）" : "被旧许可 #{license_ids.join('、')} 覆盖")
        text << (include_ids.empty? ? "，但未被新包含规则覆盖" : "；被新规则包含项 #{include_ids.join('、')} 覆盖")
        text << (exclude_ids.empty? ? "，且未命中任何新排除规则，因此可沿用现有审批。" : "；但同时命中排除规则 #{exclude_ids.join('、')}，不能判为可沿用。")
      when "re_review"
        codes << "SCOPE_CHANGED_MUST_REREVIEW"
        codes.concat(license_ids.map { |id| "OLD_LICENSE:#{id}" })
        if cause == "new_exclusion"
          codes.concat(exclude_ids.map { |id| "NEW_RULE_EXCLUDE:#{id}" })
          text = "旧许可 #{license_ids.join('、')} 原覆盖该段，但新规则排除项 #{exclude_ids.join('、')} 把更小范围从有效覆盖中剔除，许可实际范围缩小，必须按新分类重新审批。"
        else
          codes.concat(include_ids.map { |id| "NEW_RULE_INCLUDE:#{id}" })
          text = "旧许可 #{license_ids.join('、')} 原覆盖该段，但新规则包含集合（#{include_ids.join('、') || '无'}）未覆盖它，分类口径发生变化，必须重审。"
        end
      when "no_existing_approval"
        codes << "NO_OLD_LICENSE"
        codes.concat(include_ids.map { |id| "NEW_RULE_INCLUDE:#{id}" })
        text = +"该段不在任何有效旧许可范围内；"
        text << (include_ids.empty? ? "且未被新规则包含，" : "虽被新规则包含项 #{include_ids.join('、')} 覆盖，")
        text << "不存在可复用的现有审批，需按新目录另行申请。"
      else
        codes << "UNCLASSIFIED_PARTITION"
      end

      { "reason_codes" => codes.uniq, "reason_text" => text }
    end

    def build_segment(verdict, cause, set, family)
      reasons = reasons_for(verdict, cause, set, family)
      {
        "verdict" => verdict,
        "verdict_label" => VERDICT_LABELS[verdict],
        "cause" => cause,
        "address_family" => family,
        "ranges" => CIDR.range_entries(set, family),
        "address_count" => Intervals.count(set),
        "reason_codes" => reasons["reason_codes"],
        "reason_text" => reasons["reason_text"]
      }
    end

    # 在已放行的比较族内做互斥四分区
    def segments_for(set, family)
      old_union = @old_union[family]
      coverage = @coverage[family]
      carry_set = Intervals.intersect(Intervals.intersect(set, old_union), coverage["effective"])
      old_part = Intervals.intersect(set, old_union)
      changed_set = Intervals.subtract(old_part, coverage["effective"])
      exclusion_set = Intervals.intersect(changed_set, coverage["exclude"])
      not_included_set = Intervals.subtract(changed_set, coverage["exclude"])
      unlicensed_set = Intervals.subtract(set, old_union)

      segments = [
        build_segment("carry_over", "still_effective", carry_set, family),
        build_segment("re_review", "new_exclusion", exclusion_set, family),
        build_segment("re_review", "not_included", not_included_set, family),
        build_segment("no_existing_approval", "outside_old_licenses", unlicensed_set, family)
      ]
      segments.reject { |segment| segment["ranges"].empty? }
              .sort_by { |segment| segment["ranges"].first["start_int"] }
    end

    def project_mapped(evidence)
      lo, hi = evidence["intervals"].first
      Intervals.normalize([[lo & 0xffffffff, hi & 0xffffffff]])
    end

    def projection_info(evidence)
      mapped = evidence["ipv4_mapped_evidence"]
      {
        "from_family" => "ipv6",
        "mapping_prefix" => mapped["mapping_prefix"],
        "to_family" => "ipv4",
        "embedded_ipv4" => mapped["embedded_ipv4"],
        "embedded_prefix_length" => mapped["embedded_prefix_length"],
        "projected_cidrs" => CIDR.cidr_strings(project_mapped(evidence), "ipv4")
      }
    end

    def cross_family_check(raw_mapped, embedded_v4)
      mapped_ip = IPAddr.new(raw_mapped)
      v4_ip = IPAddr.new(embedded_v4)
      {
        "v4_network_include_mapped_ipv6" => v4_ip.include?(mapped_ip),
        "mapped_ipv6_include_v4_host" => mapped_ip.include?(v4_ip),
        "conclusion" => "IPAddr#include? 先比较 family，族不同直接返回 false：库不跨族确认包含，族等同只能来自策略条款。"
      }
    end

    def evaluate_asset(asset, policy)
      evidence = @parser.parse(asset["input"])
      finding = {
        "asset_id" => asset["id"],
        "name" => asset["name"],
        "zone" => asset["zone"],
        "raw_input" => asset["input"],
        "note" => asset["note"],
        "input_evidence" => evidence,
        "policy_gate" => nil,
        "matched_license_ids" => [],
        "segments" => []
      }

      unless evidence["parse_ok"]
        finding["policy_gate"] = { "status" => "not_applicable_invalid_input" }
        finding["segments"] = [{
          "verdict" => "invalid_input",
          "verdict_label" => VERDICT_LABELS["invalid_input"],
          "cause" => "parse_or_mask_error",
          "address_family" => nil,
          "ranges" => [],
          "address_count" => 0,
          "reason_codes" => ["INPUT_PARSE_ERROR:#{evidence["error"]["class"]}"],
          "reason_text" => "IPAddr 无法确认该输入：#{evidence["error"]["class"]}：#{evidence["error"]["message"]}；需先修正地址或掩码后重跑核对。"
        }]
        finding["summary"] = [{ "verdict" => "invalid_input", "address_family" => nil, "address_count" => 0 }]
        return finding
      end

      native_family = evidence["address_family"]
      mapped = evidence["ipv4_mapped_evidence"]["is_ipv4_mapped_ipv6"]
      equivalence_explicit = policy.dig("ipv4_mapped_ipv6_equivalence", "explicitly_equates_families") == true
      clause = policy["ipv4_mapped_ipv6_equivalence"]

      if mapped && !equivalence_explicit
        finding["policy_gate"] = {
          "status" => "blocked_family_evidence_insufficient",
          "decision_family" => nil,
          "policy_id" => policy["policy_id"],
          "clause_reference" => clause["clause_reference"],
          "clause_text" => clause["clause_text"],
          "library_facts" => {
            "ipaddr_reported_family" => native_family,
            "ipaddr_ipv4_question" => false,
            "ipaddr_ipv6_question" => true,
            "ipv4_mapped_question" => true,
            "embedded_ipv4" => evidence["ipv4_mapped_evidence"]["embedded_ipv4"],
            "ipaddr_native_method_family" => evidence["ipv4_mapped_evidence"]["ipaddr_native_family"],
            "cross_family_include_check" => cross_family_check(asset["input"], evidence["ipv4_mapped_evidence"]["embedded_ipv4"])
          }
        }
        finding["segments"] = [{
          "verdict" => "family_insufficient",
          "verdict_label" => VERDICT_LABELS["family_insufficient"],
          "cause" => "mapped_ipv6_without_explicit_equivalence_clause",
          "address_family" => native_family,
          "ranges" => CIDR.range_entries(evidence["intervals"], native_family),
          "address_count" => Intervals.count(evidence["intervals"]),
          "reason_codes" => [
            "FAMILY_GATE:MAPPED_IPV6",
            "POLICY_CLAUSE:NOT_EXPLICITLY_EQUATED",
            "LIBRARY_FAMILY:IPv6"
          ],
          "reason_text" => "IPAddr 确认该输入原生属于 IPv6 族的 IPv4-mapped 地址（嵌入 #{evidence["ipv4_mapped_evidence"]["embedded_ipv4"]}）；现行策略 #{policy["policy_id"]}（#{clause["clause_reference"]}）未明确将映射 IPv6 与 IPv4 视为同一地址族。即使数字上落入 IPv4 旧许可范围，也不得迁移，整段登记为地址族证据不足。"
        }]
        projected = project_mapped(evidence)
        finding["numeric_hypothesis_if_equated"] = {
          "note" => "仅按嵌入 IPv4 做的数值推演，不构成现行策略下的迁移判定；正式对照见报告 family_policy_comparison。",
          "projection" => projection_info(evidence),
          "segments" => segments_for(projected, "ipv4")
        }
      elsif mapped
        projected = project_mapped(evidence)
        finding["policy_gate"] = {
          "status" => "passed_explicit_equivalence",
          "decision_family" => "ipv4",
          "policy_id" => policy["policy_id"],
          "clause_reference" => clause["clause_reference"],
          "clause_text" => clause["clause_text"],
          "projection" => projection_info(evidence)
        }
        finding["segments"] = segments_for(projected, "ipv4")
        finding["matched_license_ids"] = intersecting_license_ids(projected, "ipv4")
      else
        finding["policy_gate"] = {
          "status" => "passed_native_family",
          "decision_family" => native_family,
          "policy_id" => policy["policy_id"],
          "clause_reference" => nil,
          "clause_text" => nil
        }
        finding["segments"] = segments_for(evidence["intervals"], native_family)
        finding["matched_license_ids"] = intersecting_license_ids(evidence["intervals"], native_family)
      end

      finding["summary"] = finding["segments"].map do |segment|
        { "verdict" => segment["verdict"], "address_family" => segment["address_family"], "address_count" => segment["address_count"] }
      end
      finding
    end

    def build_ledger(entry)
      license = entry[:item]
      evidence = entry[:evidence]
      unless evidence["parse_ok"]
        return {
          "license_id" => license["id"],
          "approval_ref" => license["approval_ref"],
          "license_status" => license["status"],
          "declared_family" => license["declared_family"],
          "raw_cidr" => license["cidr"],
          "scope_note" => license["note"],
          "input_evidence" => evidence,
          "parts" => [],
          "count_reconciliation" => { "equals_partition" => false, "reason" => "license cidr parse failed" }
        }
      end

      family = evidence["address_family"]
      licensed_set = evidence["intervals"]
      coverage = @coverage[family]
      carry_set = Intervals.intersect(licensed_set, coverage["effective"])
      changed_set = Intervals.subtract(licensed_set, coverage["effective"])
      exclusion_set = Intervals.intersect(changed_set, coverage["exclude"])
      not_included_set = Intervals.subtract(changed_set, coverage["exclude"])

      parts = [
        build_segment("carry_over", "still_effective", carry_set, family),
        build_segment("re_review", "new_exclusion", exclusion_set, family),
        build_segment("re_review", "not_included", not_included_set, family)
      ].reject { |part| part["ranges"].empty? }
       .sort_by { |part| part["ranges"].first["start_int"] }

      carry_count = Intervals.count(carry_set)
      rereview_count = Intervals.count(changed_set)
      licensed_count = Intervals.count(licensed_set)

      {
        "license_id" => license["id"],
        "approval_ref" => license["approval_ref"],
        "license_status" => license["status"],
        "declared_family" => license["declared_family"],
        "raw_cidr" => license["cidr"],
        "scope_note" => license["note"],
        "input_evidence" => evidence,
        "licensed_ranges" => CIDR.range_entries(licensed_set, family),
        "licensed_address_count" => licensed_count,
        "parts" => parts,
        "count_reconciliation" => {
          "licensed_address_count" => licensed_count,
          "carry_over_address_count" => carry_count,
          "re_review_address_count" => rereview_count,
          "equals_partition" => licensed_count == carry_count + rereview_count
        }
      }
    end

    def build_rollup(findings, ledger)
      asset_groups = {}
      findings.each do |finding|
        if finding["input_evidence"]["parse_ok"] == false
          key = "invalid_input/unknown-family"
          group = asset_groups[key] ||= { "asset_count" => 0, "segment_count" => 0, "address_count" => 0 }
          group["asset_count"] += 1
          group["segment_count"] += finding["segments"].size
          next
        end
        finding["segments"].each do |segment|
          key = "#{segment["verdict"]}/#{segment["address_family"] || 'unknown'}"
          group = asset_groups[key] ||= { "segment_count" => 0, "address_count" => 0 }
          group["segment_count"] += 1
          group["address_count"] += segment["address_count"]
        end
      end

      ledger_groups = {}
      ledger.each do |license_row|
        license_row["parts"].each do |part|
          key = "#{part["verdict"]}/#{part["cause"]}/#{part["address_family"]}"
          group = ledger_groups[key] ||= { "partition_count" => 0, "address_count" => 0, "license_ids" => [] }
          group["partition_count"] += 1
          group["address_count"] += part["address_count"]
          group["license_ids"] << license_row["license_id"]
        end
      end

      {
        "asset_segment_groups" => asset_groups.sort.to_h,
        "license_ledger_groups" => ledger_groups.sort.to_h,
        "count_note" => "资产行之间存在主机行/前缀行包含关系，行级地址计数不可跨资产相加；许可台账按许可范围互斥切分，是迁移范围与原因的权威口径。"
      }
    end
  end

  module OrderCheck
    PERMUTATIONS = {
      "identity" => [],
      "rules_reversed" => ["rules_reverse"],
      "assets_reversed" => ["assets_reverse"],
      "licenses_reversed" => ["licenses_reverse"],
      "rules_and_assets_reversed" => %w[rules_reverse assets_reverse],
      "rules_shuffled_seed_20261207" => ["rules_shuffle"],
      "assets_shuffled_seed_20261207" => ["assets_shuffle"],
      "all_shuffled_seed_20261207" => %w[rules_shuffle assets_shuffle licenses_shuffle]
    }.freeze

    module_function

    def run(scenario)
      digests = {}
      fingerprint = nil
      PERMUTATIONS.each do |name, mutations|
        permuted = JSON.parse(JSON.generate(scenario))
        mutations.each { |mutation| mutate!(permuted, mutation) }
        report = Engine.new(permuted).evaluate("active")
        digests[name] = Canonical.digest(report)
        fingerprint ||= ledger_fingerprint(report)
      end
      consistent = digests.values.uniq.size == 1
      {
        "permutations" => PERMUTATIONS.keys,
        "canonical_digest_by_permutation" => digests,
        "digest_consistent" => consistent,
        "license_ledger_fingerprint" => fingerprint
      }
    end

    def mutate!(scenario, mutation)
      rng = Random.new(20261207)
      case mutation
      when "rules_reverse" then scenario["new_rules"].reverse!
      when "assets_reverse" then scenario["assets"].reverse!
      when "licenses_reverse" then scenario["old_licenses"].reverse!
      when "rules_shuffle" then scenario["new_rules"].shuffle!(random: rng)
      when "assets_shuffle" then scenario["assets"].shuffle!(random: rng)
      when "licenses_shuffle" then scenario["old_licenses"].shuffle!(random: rng)
      end
    end

    def ledger_fingerprint(report)
      report["old_license_ledger"].sort_by { |row| row["license_id"] }.map do |row|
        [
          row["license_id"],
          row["parts"].map do |part|
            [
              part["verdict"],
              part["cause"],
              part["ranges"].flat_map { |range| range["cidrs"] }.sort,
              part["reason_codes"].sort
            ]
          end
        ]
      end.to_h
    end
  end

  module ReportText
    module_function

    def cidr_list(ranges)
      ranges.flat_map { |range| range["cidrs"] }.join(", ")
    end

    def segment_lines(segment, indent)
      pad = " " * indent
      result = []
      result << "#{pad}· [#{segment["verdict"]}] #{segment["verdict_label"]}"
      result << "#{pad}  原因码：#{segment["reason_codes"].join(" ")}"
      result << "#{pad}  原因：#{segment["reason_text"]}"
      if segment["ranges"].empty?
        result << "#{pad}  区间：（无）"
      else
        segment["ranges"].each do |range|
          result << "#{pad}  区间 #{range["start"]} .. #{range["end"]} 整数[#{range["start_int"]}, #{range["end_int"]}] 地址数=#{range["address_count"]}"
          result << "#{pad}    可重算 CIDR：#{range["cidrs"].join(" , ")}"
        end
        result << "#{pad}  合计地址数（#{segment["address_family"]} 族）：#{segment["address_count"]}"
      end
      result
    end

    def mapped_view_lines(view, indent)
      pad = " " * indent
      [
        "#{pad}- #{view["asset_id"]} #{view["raw_input"]} 闸门=#{view["gate_status"]}",
        "#{pad}  " + view["segments"].map do |segment|
          "#{segment["verdict"]}(#{segment["cause"]})=#{segment["cidrs"].join("+")} [#{segment["reason_codes"].join(";")}]"
        end.join(" | ")
      ]
    end

    def render(report)
      out = []
      emit = ->(text = "") { out << text }

      emit.call("=" * 78)
      emit.call("代理资产目录分类规则更换 · 审批复用离线核对报告")
      emit.call("场景 #{report["scenario_id"]}｜#{report["title"]}")
      env = report["prototype"]
      emit.call("原型 ProxyMigration #{env["version"]}｜Ruby #{env["ruby_version"]}｜IPAddr #{env["ipaddr_version"]}")
      emit.call("IPAddr 加载位置：#{env["ipaddr_loaded_from"]}")
      policy = report["policy"]
      emit.call("主判定策略：#{policy["policy_id"]} #{policy["title"]}（族等同条款：#{policy["ipv4_mapped_ipv6_equivalence"]["status"]}）")
      emit.call("=" * 78)
      emit.call

      emit.call("一、核对方法（区间集合代数，结果可重算）")
      report["methodology"].each { |item| emit.call("  - #{item}") }
      emit.call

      emit.call("二、地址族 / 有效掩码 / 库可确认范围 留证索引（每个原始输入一条）")
      report["evidence_index"].sort.each do |raw, evidence|
        if evidence["parse_ok"] == false
          emit.call("  [输入] #{raw}")
          emit.call("      解析失败：#{evidence["error"]["class"]} —— #{evidence["error"]["message"]}")
          next
        end
        range = evidence["library_confirmed_range"]
        mask = evidence["mask_evidence"]
        fam = evidence["address_family"]
        emit.call("  [输入] #{raw}")
        emit.call("      地址族=#{fam}（#{evidence["family_evidence"]["family_constant"]}）；IPAddr#ipv4?=#{evidence["family_evidence"]["ipaddr_ipv4_question"]}，IPAddr#ipv6?=#{evidence["family_evidence"]["ipaddr_ipv6_question"]}")
        emit.call("      掩码：输入=#{mask["supplied_prefix_text"] || '裸地址(按主机前缀)'} → prefix=#{mask["prefix_length"]}（合法范围 #{mask["valid_prefix_range"]}），mask_valid=#{evidence["mask_valid"]}，netmask=#{mask["netmask"]}")
        emit.call("      库确认区间：#{range["network"]} .. #{range["broadcast"]}")
        emit.call("                整数 [#{range["network_int"]}, #{range["broadcast_int"]}]；规范 CIDR #{range["canonical_cidr"]}")
        checks = range["ipaddr_include_checks"]
        before = checks["ipaddr_exclude_before_network"].nil? ? "-" : checks["ipaddr_exclude_before_network"]
        after = checks["ipaddr_exclude_after_broadcast"].nil? ? "-" : checks["ipaddr_exclude_after_broadcast"]
        emit.call("      IPAddr#include? 自检（true=库确认该判定成立）：含网络地址=#{checks["ipaddr_include_network"]}，含广播地址=#{checks["ipaddr_include_broadcast"]}，网前地址被排除=#{before}，播后地址被排除=#{after}")
        mapped = evidence["ipv4_mapped_evidence"]
        if mapped["is_ipv4_mapped_ipv6"]
          emit.call("      IPv4-mapped 证据：是；映射前缀 #{mapped["mapping_prefix"]}；IPAddr#native 得嵌入 IPv4=#{mapped["embedded_ipv4"]}（嵌入前缀 /#{mapped["embedded_prefix_length"]}）")
        end
      end
      emit.call

      emit.call("三、新旧规则的实际覆盖（集合语义，与书写顺序无关）")
      report["coverage_evidence"]["rules"].each do |rule|
        evidence = rule["input_evidence"]
        emit.call("  #{rule["rule_id"]} #{rule["action"].ljust(7)} #{evidence["raw"]} #{evidence["address_family"] || "?"}  [#{rule["category"]}]")
        emit.call("      规则理由：#{rule["reason"]}")
      end
      report["coverage_evidence"]["aggregate_by_family"].each do |agg|
        fam = agg["address_family"]
        emit.call("  [#{fam}] 包含并集 #{agg["include_address_count"]} 地址：#{cidr_list(agg["include_ranges"])}")
        emit.call("  [#{fam}] 排除并集 #{agg["exclude_address_count"]} 地址：#{cidr_list(agg["exclude_ranges"])}")
        emit.call("  [#{fam}] 新规则有效覆盖 #{agg["effective_address_count"]} 地址：#{cidr_list(agg["effective_ranges"])}")
      end
      emit.call

      emit.call("四、旧许可台账：可沿用 / 必须重审 的互斥区间与原因（权威迁移口径）")
      report["old_license_ledger"].each do |license_row|
        emit.call("  ◆ #{license_row["license_id"]}（#{license_row["approval_ref"]}，状态 #{license_row["license_status"]}，申报族 #{license_row["declared_family"]}）#{license_row["raw_cidr"]}")
        emit.call("      说明：#{license_row["scope_note"]}")
        reconciliation = license_row["count_reconciliation"]
        emit.call("      许可范围：#{cidr_list(license_row["licensed_ranges"])}（共 #{license_row["licensed_address_count"]} 地址；分区对账 #{reconciliation["licensed_address_count"]}=#{reconciliation["carry_over_address_count"]}+#{reconciliation["re_review_address_count"]}，一致=#{reconciliation["equals_partition"]}）")
        if license_row["parts"].empty?
          emit.call("      （无有效分区或解析失败）")
        end
        license_row["parts"].each { |part| segment_lines(part, 6).each { |line| emit.call(line) } }
      end
      emit.call

      emit.call("五、资产行逐行判定（行级视角；主机行与前缀行可能重叠）")
      report["asset_findings"].each do |finding|
        gate = finding["policy_gate"] || {}
        emit.call("  ■ #{finding["asset_id"]} #{finding["name"]} <#{finding["zone"]}> 输入 #{finding["raw_input"]}")
        emit.call("      备注：#{finding["note"]}")
        emit.call("      族闸门：#{gate["status"]}" + (gate["decision_family"] ? " → 比较族 #{gate["decision_family"]}" : ""))
        if gate["status"] == "blocked_family_evidence_insufficient"
          emit.call("      策略条款：#{gate["policy_id"]} / #{gate["clause_reference"]}")
          emit.call("      条款原文：#{gate["clause_text"]}")
          facts = gate["library_facts"]
          cross = facts["cross_family_include_check"]
          emit.call("      库事实：IPAddr 族=#{facts["ipaddr_reported_family"]}，ipv6?=#{facts["ipaddr_ipv6_question"]}，ipv4_mapped?=#{facts["ipv4_mapped_question"]}，嵌入=#{facts["embedded_ipv4"]}")
          emit.call("      跨族包含实测：v4(#{facts["embedded_ipv4"]}).include?(mapped)=#{cross["v4_network_include_mapped_ipv6"]}；mapped.include?(v4)=#{cross["mapped_ipv6_include_v4_host"]}")
        elsif gate["projection"]
          proj = gate["projection"]
          emit.call("      显式同族投影：#{proj["from_family"]} → #{proj["to_family"]}，嵌入 #{proj["embedded_ipv4"]}/#{proj["embedded_prefix_length"]}，投影 CIDR #{proj["projected_cidrs"].join(", ")}")
        end
        finding["segments"].each { |segment| segment_lines(segment, 6).each { |line| emit.call(line) } }
        hypothesis = finding["numeric_hypothesis_if_equated"]
        if hypothesis
          emit.call("      〔数值推演·非现行判定〕若策略明确等同，投影后分区为：")
          hypothesis["segments"].each do |segment|
            emit.call("        · #{segment["verdict"]}/#{segment["cause"]}：#{segment["ranges"].flat_map { |r| r["cidrs"] }.join(", ")}｜#{segment["reason_codes"].join(" ")}")
          end
        end
      end
      emit.call

      if report["family_policy_comparison"]
        comparison = report["family_policy_comparison"]
        emit.call("六、地址族策略对照：现行策略 vs 明确等同修订（仅映射地址行）")
        emit.call("  现行 #{comparison["active_policy_id"]}：")
        comparison["mapped_assets_under_active"].each { |view| mapped_view_lines(view, 4).each { |line| emit.call(line) } }
        emit.call("  修订 #{comparison["explicit_amendment_policy_id"]}：")
        comparison["mapped_assets_under_explicit_amendment"].each { |view| mapped_view_lines(view, 4).each { |line| emit.call(line) } }
        emit.call
      end

      if report["order_invariance"]
        order = report["order_invariance"]
        emit.call("七、规则/资产行顺序交换一致性（规范化 JSON SHA256）")
        order["canonical_digest_by_permutation"].each do |name, digest|
          emit.call("  #{name.ljust(34)} #{digest[0, 16]}…")
        end
        emit.call("  结论：#{order["digest_consistent"] ? "一致：八种顺序排列的许可范围与原因完全相同" : "不一致"}")
        emit.call
      end

      emit.call("八、重算与复现")
      emit.call("  ruby migration_check/migration_check.rb run          # 生成 out/migration-report.json 与 .txt")
      emit.call("  ruby migration_check/migration_check.rb selftest     # 内置断言、穷举预言机与顺序校验")
      emit.call("  ruby migration_check/migration_check.rb check-order  # 单独跑顺序交换一致性")
      emit.call("  也可在 irb 中 require 'ipaddr'，用报告里的 CIDR/整数区间自行重算交集、差集与 IPAddr#include?。")
      out.join("\n")
    end
  end

  class SelfTest
    def self.run(data_path)
      scenario = JSON.parse(File.read(data_path))
      failures = []
      checks = 0

      check = lambda do |name, condition, detail = ""|
        checks += 1
        if condition
          puts "  ok   - #{name}"
        else
          puts "  FAIL - #{name} #{detail}"
          failures << "#{name}: #{detail}"
        end
      end

      puts "[selftest] 1. IPAddr 解析与留证"
      parser = Parser.new
      ev16 = parser.parse("10.10.5.20/16")
      check.call("主机位被掩码为网络地址", ev16["parse_ok"] && ev16["library_confirmed_range"]["canonical_cidr"] == "10.10.0.0/16", ev16["library_confirmed_range"].inspect)
      check.call("10.10.0.0 整数起点", ev16["library_confirmed_range"]["network_int"] == 168_427_520)
      bad4 = parser.parse("10.20.0.0/33")
      check.call("IPv4 /33 被判无效并留错", !bad4["parse_ok"] && bad4["error"]["class"] == "IPAddr::InvalidPrefixError", bad4.inspect)
      bad6 = parser.parse("2001:db8::/129")
      check.call("IPv6 /129 被判无效并留错", !bad6["parse_ok"] && bad6["error"]["class"] == "IPAddr::InvalidPrefixError")
      mapped = parser.parse("::ffff:10.10.5.20")
      check.call("映射地址识别为 IPv6 且带嵌入 IPv4", mapped["address_family"] == "ipv6" && mapped["ipv4_mapped_evidence"]["is_ipv4_mapped_ipv6"] && mapped["ipv4_mapped_evidence"]["embedded_ipv4"] == "10.10.5.20")
      check.call("IPAddr 跨族 include 为 false", !IPAddr.new("10.10.0.0/16").include?(IPAddr.new("::ffff:10.10.5.20")))

      puts "[selftest] 2. 区间代数与黄金 CIDR"
      lic101 = parser.parse("10.10.0.0/16")["intervals"]
      hole101 = parser.parse("10.10.5.0/24")["intervals"]
      carry101 = Intervals.subtract(lic101, hole101)
      expected101 = %w[
        10.10.0.0/22 10.10.4.0/24 10.10.6.0/23 10.10.8.0/21 10.10.16.0/20
        10.10.32.0/19 10.10.64.0/18 10.10.128.0/17
      ]
      check.call("LIC-101 可沿用 CIDR 分解与手算一致", CIDR.cidr_strings(carry101, "ipv4") == expected101, CIDR.cidr_strings(carry101, "ipv4").inspect)
      check.call("LIC-101 可沿用地址数 65280", Intervals.count(carry101) == 65_280, Intervals.count(carry101).to_s)

      doc2 = parser.parse("203.0.113.0/24")["intervals"]
      hole28 = parser.parse("203.0.113.16/28")["intervals"]
      carry_doc2 = Intervals.subtract(doc2, hole28)
      expected_doc2 = %w[203.0.113.0/28 203.0.113.32/27 203.0.113.64/26 203.0.113.128/25]
      check.call("DOC-77 可沿用 CIDR 分解一致", CIDR.cidr_strings(carry_doc2, "ipv4") == expected_doc2, CIDR.cidr_strings(carry_doc2, "ipv4").inspect)
      check.call("DOC-77 可沿用地址数 240", Intervals.count(carry_doc2) == 240)

      v648 = parser.parse("2001:db8:abcd::/48")["intervals"]
      v656 = parser.parse("2001:db8:abcd:ef00::/56")["intervals"]
      carry_v6 = Intervals.subtract(v648, v656)
      check.call("IPv6 /48 减 /56 地址数恒等", Intervals.count(carry_v6) == (1 << 80) - (1 << 72))
      check.call("IPv6 排除块规范 CIDR", CIDR.cidr_strings(v656, "ipv6") == ["2001:db8:abcd:ef00::/56"])

      puts "[selftest] 3. 用 IPAddr 遍历 10.10/16 做独立穷举预言机"
      net = IPAddr.new("10.10.0.0/16")
      hole = IPAddr.new("10.10.5.0/24")
      mismatch = 0
      net.to_range.each do |ip|
        expected_in_carry = !hole.include?(ip)
        actual_in_carry = Intervals.contains?(carry101, ip.to_i)
        mismatch += 1 if expected_in_carry != actual_in_carry
      end
      check.call("65536 个地址逐一与 IPAddr 判定一致", mismatch.zero?, "mismatch=#{mismatch}")

      puts "[selftest] 4. 端到端（现行严格策略）"
      report = Engine.new(scenario).evaluate("active")
      assets = report["asset_findings"].each_with_object({}) { |f, h| h[f["asset_id"]] = f }

      seg_buckets = lambda do |finding_id|
        assets[finding_id]["segments"].map { |s| [s["verdict"], s["cause"], s["ranges"].flat_map { |r| r["cidrs"] }, s["reason_codes"]] }
      end

      wide = assets["A-PRIV-WIDE-ROW"]["segments"]
      wide_carry = wide.find { |s| s["verdict"] == "carry_over" }
      wide_rereview = wide.find { |s| s["verdict"] == "re_review" }
      check.call("A-PRIV-WIDE-ROW 可沿用 8 个 CIDR", wide_carry && wide_carry["ranges"].flat_map { |r| r["cidrs"] } == expected101)
      check.call("A-PRIV-WIDE-ROW 重审段为 10.10.5.0/24 且原因含 NR-020/LIC-101",
                 wide_rereview && wide_rereview["cause"] == "new_exclusion" &&
                 wide_rereview["ranges"].flat_map { |r| r["cidrs"] } == ["10.10.5.0/24"] &&
                 wide_rereview["reason_codes"].include?("NEW_RULE_EXCLUDE:NR-020") &&
                 wide_rereview["reason_codes"].include?("OLD_LICENSE:LIC-101"))
      check.call("A-PRIV-CARVE-HOST 单段重审 /32", seg_buckets.call("A-PRIV-CARVE-HOST").first&.then { |v, _c, cidrs| v == "re_review" && cidrs == ["10.10.5.20/32"] })
      check.call("A-PRIV-CORE 可沿用 /32", seg_buckets.call("A-PRIV-CORE").first&.then { |v, _c, cidrs| v == "carry_over" && cidrs == ["10.10.1.10/32"] })
      check.call("A-PRIV-EDGE 可沿用 /32", seg_buckets.call("A-PRIV-EDGE").first&.then { |v, _c, cidrs| v == "carry_over" && cidrs == ["10.10.9.9/32"] })
      check.call("A-PRIV-OUTSIDE-LIC 判无旧许可", seg_buckets.call("A-PRIV-OUTSIDE-LIC").first&.then { |v, _c, cidrs| v == "no_existing_approval" && cidrs == ["10.20.0.1/32"] })
      check.call("A-LOOP-V4-WIDE 整 /8 可沿用", seg_buckets.call("A-LOOP-V4-WIDE").first&.then { |v, _c, cidrs| v == "carry_over" && cidrs == ["127.0.0.0/8"] })
      check.call("A-LOOP-V6 ::1 可沿用", seg_buckets.call("A-LOOP-V6").first&.then { |v, _c, cidrs| v == "carry_over" && cidrs == ["::1/128"] })
      doc2_wide = assets["A-DOC-2-WIDE"]["segments"]
      check.call("A-DOC-2-WIDE 可沿用 4 CIDR", doc2_wide.find { |s| s["verdict"] == "carry_over" }&.dig("ranges")&.flat_map { |r| r["cidrs"] } == expected_doc2)
      check.call("A-DOC-2-WIDE 重审 .16/28", doc2_wide.find { |s| s["verdict"] == "re_review" }&.dig("ranges")&.flat_map { |r| r["cidrs"] } == ["203.0.113.16/28"])
      v6_wide = assets["A-DOC-V6-WIDE"]["segments"]
      check.call("A-DOC-V6-WIDE 重审 /56", v6_wide.find { |s| s["verdict"] == "re_review" }&.dig("ranges")&.flat_map { |r| r["cidrs"] } == ["2001:db8:abcd:ef00::/56"])

      %w[A-MAP-CORE A-MAP-CARVE A-MAP-DOC A-MAP-UNLICENSED].each do |id|
        finding = assets[id]
        check.call("#{id} 现行策略下地址族证据不足",
                   finding["policy_gate"]["status"] == "blocked_family_evidence_insufficient" &&
                   finding["segments"].size == 1 && finding["segments"].first["verdict"] == "family_insufficient" &&
                   !finding["numeric_hypothesis_if_equated"].nil?)
      end
      %w[A-BAD-V4-PREFIX A-BAD-V6-PREFIX].each do |id|
        check.call("#{id} 判 invalid_input", assets[id]["segments"].first["verdict"] == "invalid_input")
      end

      puts "[selftest] 5. 显式同族修订下映射行解锁"
      amend = Engine.new(scenario).evaluate("explicit_amendment")
      amend_assets = amend["asset_findings"].each_with_object({}) { |f, h| h[f["asset_id"]] = f }
      map_core = amend_assets["A-MAP-CORE"]["segments"].first
      check.call("修订下 A-MAP-CORE 投影为 10.10.1.10/32 可沿用",
                 amend_assets["A-MAP-CORE"]["policy_gate"]["status"] == "passed_explicit_equivalence" &&
                 map_core["verdict"] == "carry_over" && map_core["ranges"].flat_map { |r| r["cidrs"] } == ["10.10.1.10/32"])
      map_carve = amend_assets["A-MAP-CARVE"]["segments"].first
      check.call("修订下 A-MAP-CARVE 投影后判重审",
                 map_carve["verdict"] == "re_review" && map_carve["ranges"].flat_map { |r| r["cidrs"] } == ["10.10.5.20/32"] &&
                 map_carve["reason_codes"].include?("NEW_RULE_EXCLUDE:NR-020"))
      map_doc = amend_assets["A-MAP-DOC"]["segments"].first
      check.call("修订下 A-MAP-DOC 可沿用 192.0.2.10/32",
                 map_doc["verdict"] == "carry_over" && map_doc["ranges"].flat_map { |r| r["cidrs"] } == ["192.0.2.10/32"])
      map_unlic = amend_assets["A-MAP-UNLICENSED"]["segments"].first
      check.call("修订下 A-MAP-UNLICENSED 判无旧许可",
                 map_unlic["verdict"] == "no_existing_approval" && map_unlic["ranges"].flat_map { |r| r["cidrs"] } == ["172.31.9.9/32"])

      puts "[selftest] 6. 许可台账与同范围资产行判定一致"
      ledger_by_id = report["old_license_ledger"].each_with_object({}) { |row, h| h[row["license_id"]] = row }
      [
        ["LIC-LOOP-01", "A-LOOP-V4-WIDE"],
        ["LIC-101", "A-PRIV-WIDE-ROW"],
        ["LIC-DOC-77", "A-DOC-2-WIDE"],
        ["LIC-V6-DOC", "A-DOC-V6-WIDE"]
      ].each do |license_id, asset_id|
        ledger_buckets = ledger_by_id[license_id]["parts"].group_by { |p| [p["verdict"], p["cause"]] }
                                          .transform_values { |parts| parts.flat_map { |p| p["ranges"].flat_map { |r| r["cidrs"] } }.sort }
        asset_buckets = assets[asset_id]["segments"].group_by { |s| [s["verdict"], s["cause"]] }
                                     .transform_values { |segments| segments.flat_map { |s| s["ranges"].flat_map { |r| r["cidrs"] } }.sort }
        check.call("#{license_id} 台账与 #{asset_id} 分区 CIDR 完全一致", ledger_buckets == asset_buckets,
                   "ledger=#{ledger_buckets.inspect} asset=#{asset_buckets.inspect}")
        check.call("#{license_id} 地址数对账成立", ledger_by_id[license_id]["count_reconciliation"]["equals_partition"] == true)
      end

      puts "[selftest] 7. 顺序交换一致性"
      order = OrderCheck.run(scenario)
      check.call("8 种顺序排列规范化摘要一致", order["digest_consistent"] == true, order["canonical_digest_by_permutation"].inspect)
      check.call("重复构建报告摘要稳定", Canonical.digest(Engine.new(scenario).evaluate("active")) == Canonical.digest(report))

      puts "[selftest] 8. 报告 CIDR 可被 IPAddr 重算回区间"
      roundtrip_failures = []
      collect_range_entries = lambda do |entries|
        entries.each do |entry|
          next unless entry.is_a?(Hash) && entry.key?("cidrs") && entry.key?("start_int")
          parsed_intervals = entry["cidrs"].map { |cidr| Parser.new.parse(cidr) }.map { |ev| ev["intervals"] }.flatten(1)
          rebuilt = Intervals.normalize(parsed_intervals)
          expected = [[entry["start_int"], entry["end_int"]]]
          roundtrip_failures << cidr_label(entry) if rebuilt != expected
        end
      end
      report["asset_findings"].each { |f| f["segments"].each { |s| collect_range_entries.call(s["ranges"]) } }
      report["old_license_ledger"].each { |l| l["parts"].each { |p| collect_range_entries.call(p["ranges"]) } }
      report["coverage_evidence"]["aggregate_by_family"].each do |agg|
        %w[include_ranges exclude_ranges effective_ranges].each { |key| collect_range_entries.call(agg[key]) }
      end
      check.call("所有输出 CIDR 重解析后区间与端点一致", roundtrip_failures.empty?, roundtrip_failures.first(5).inspect)

      puts
      puts "[selftest] 结果：#{checks - failures.size}/#{checks} 项通过，#{failures.size} 项失败"
      if failures.any?
        failures.each { |failure| puts "  - #{failure}" }
        exit 1
      end
      puts "[selftest] ALL CHECKS PASSED"
    end

    def self.cidr_label(entry)
      entry["cidrs"].join(",")
    end
  end

  module CLI
    DEFAULT_DATA = File.expand_path("scenario.json", __dir__)
    DEFAULT_OUT = File.expand_path("out", __dir__)

    VALUE_OPTIONS = %w[--data --out --policy].freeze

    # 先从 argv 中取出子命令（允许选项出现在子命令前后），并把命令 token 移出 argv，
    # 剩下的全部交给 OptionParser，避免“子命令后的选项被 order! 忽略”。
    def self.extract_command(argv)
      index = 0
      while index < argv.size
        token = argv[index]
        if token == "--"
          return argv[index + 1] || "run"
        elsif token.start_with?("-")
          if VALUE_OPTIONS.include?(token)
            index += 2
          elsif token.include?("=")
            index += 1
          else
            index += 1
          end
        else
          argv.delete_at(index)
          return token
        end
      end
      "run"
    end

    def self.run(argv)
      options = { data: DEFAULT_DATA, out: DEFAULT_OUT, policy: "active" }
      command = extract_command(argv)
      parser = OptionParser.new do |op|
        op.banner = "用法：ruby migration_check.rb [run|selftest|check-order] [--data 场景.json] [--out 目录] [--policy active|amendment]"
        op.on("--data PATH", "场景 JSON（默认：#{DEFAULT_DATA}）") { |value| options[:data] = value }
        op.on("--out DIR", "报告输出目录（默认：#{DEFAULT_OUT}）") { |value| options[:out] = value }
        op.on("--policy KEY", "主策略：active=现行严格条款（默认）；amendment=显式同族修订") { |value| options[:policy] = value }
        op.on("-h", "--help", "显示帮助") { puts op; exit 0 }
      end
      begin
        parser.parse!(argv)
      rescue OptionParser::ParseError => error
        warn "参数错误：#{error.message}"
        warn parser.help
        exit 2
      end

      case command
      when "run" then run_command(options)
      when "selftest" then SelfTest.run(options[:data])
      when "check-order" then check_order_command(options[:data])
      else
        warn "未知命令：#{command}（可用 run / selftest / check-order）"
        exit 2
      end
    end

    def self.load_scenario(path)
      raise "场景文件不存在：#{path}" unless File.file?(path)
      JSON.parse(File.read(path))
    end

    def self.mapped_view(report)
      report["asset_findings"]
           .select { |finding| finding["raw_input"].include?("::ffff:") }
           .map do |finding|
             {
               "asset_id" => finding["asset_id"],
               "raw_input" => finding["raw_input"],
               "gate_status" => finding["policy_gate"]["status"],
               "segments" => finding["segments"].map do |segment|
                 {
                   "verdict" => segment["verdict"],
                   "cause" => segment["cause"],
                   "address_family" => segment["address_family"],
                   "cidrs" => segment["ranges"].flat_map { |range| range["cidrs"] },
                   "reason_codes" => segment["reason_codes"]
                 }
               end
             }
           end
    end

    def self.run_command(options)
      scenario = load_scenario(options[:data])
      primary_key = options[:policy] == "amendment" ? "explicit_amendment" : "active"
      primary = Engine.new(scenario).evaluate(primary_key)
      active_report = Engine.new(scenario).evaluate("active")
      amendment_report = Engine.new(scenario).evaluate("explicit_amendment")
      order = OrderCheck.run(scenario)

      primary["order_invariance"] = order
      primary["family_policy_comparison"] = {
        "active_policy_id" => active_report["policy"]["policy_id"],
        "explicit_amendment_policy_id" => amendment_report["policy"]["policy_id"],
        "mapped_assets_under_active" => mapped_view(active_report),
        "mapped_assets_under_explicit_amendment" => mapped_view(amendment_report)
      }

      FileUtils.mkdir_p(options[:out])
      json_path = File.join(options[:out], "migration-report.json")
      text_path = File.join(options[:out], "migration-report.txt")
      File.write(json_path, JSON.pretty_generate(Canonical.canonicalize(primary)))
      File.write(text_path, ReportText.render(primary))

      puts "[proxy-migration] 场景 #{scenario["scenario_id"]}；主策略 #{primary["policy"]["policy_id"]} (#{primary_key})"
      puts "[proxy-migration] 顺序一致性：#{order["digest_consistent"] ? 'OK' : 'FAIL'}（#{order["permutations"].size} 种排列，摘要 #{order["canonical_digest_by_permutation"].values.first[0, 16]}…）"
      primary["verdict_rollup"]["asset_segment_groups"].each do |key, group|
        puts "[proxy-migration]   #{key}: #{group.fetch("segment_count", group["asset_count"])} 段/行，地址数 #{group["address_count"].inspect}"
      end
      puts "[proxy-migration] JSON 报告：#{json_path}"
      puts "[proxy-migration] 文本报告：#{text_path}"
    end

    def self.check_order_command(data_path)
      scenario = load_scenario(data_path)
      order = OrderCheck.run(scenario)
      puts "顺序交换一致性核对（规则 / 资产行 / 许可）"
      order["canonical_digest_by_permutation"].each do |name, digest|
        puts "  #{name.ljust(34)} #{digest}"
      end
      puts "结论：#{order["digest_consistent"] ? '全部规范化摘要一致，许可范围与原因不随顺序变化' : '不一致！'}"
      exit(order["digest_consistent"] ? 0 : 1)
    end
  end
end

if __FILE__ == $PROGRAM_NAME
  ProxyMigration::CLI.run(ARGV)
end
