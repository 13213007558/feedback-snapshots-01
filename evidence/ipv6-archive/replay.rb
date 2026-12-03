# frozen_string_literal: true

# IPv6 证据重放原型: 将两种旧格式迁移到 ipv6-evidence/1 归档约定。
#
# 确定性保证: 输出仅是输入文件的纯函数。不读取当前机器的网络状态
# (不调用 Socket / if_nametoindex / 网络接口枚举), 不写时间戳,
# 不从相邻记录补全缺失字段。相同输入重放必得字节级相同结论。

require "json"
require "digest"
require "ipaddr"

SCHEMA = "ipv6-evidence/1"

# 旧格式 B: 含区域和前缀的文本, 如 "fe80::1%eth0/64"。
# 注意: 直接把整串交给 IPAddr.new 会被 /64 掩码吃掉主机位,
# 因此先手工拆出前缀, 只把 地址%区域 交给库解析。
def replay_legacy_text(record_id, raw)
  addr_part = raw
  prefix_len = nil
  if raw =~ %r{/(\d+)\z}
    prefix_len = Integer(Regexp.last_match(1))
    addr_part = raw[0...-Regexp.last_match(0).length]
    raise "#{record_id}: 前缀越界 #{prefix_len}" unless prefix_len.between?(0, 128)
  end
  ip = IPAddr.new(addr_part) # 不带前缀, 位串原样保留
  raise "#{record_id}: 非 IPv6 记录" unless ip.ipv6?

  zone = ip.zone_id
  zone = zone[1..] if zone&.start_with?("%") # 库的 zone_id 带前导 '%', 归档存裸名
  build_record(record_id, "legacy-text-v2", raw, ip, prefix_len, zone)
end

# 旧格式 A: 仅 IPAddr 网络字节 (16 字节大端 hex)。
def replay_legacy_bytes(record_id, raw)
  packed = [raw].pack("H*")
  raise "#{record_id}: 字节长度 #{packed.bytesize}, 期望 16" unless packed.bytesize == 16
  ip = IPAddr.new_ntoh(packed)
  build_record(record_id, "legacy-bytes-v1", raw, ip, nil, nil)
end

def build_record(record_id, source_format, raw, ip, prefix_len, zone)
  addr_hex = ip.hton.unpack1("H*")

  # 库内自洽性校验 (复核员可仅凭库重新验证的部分)
  raise "#{record_id}: 位串回读不一致" unless IPAddr.new_ntoh(ip.hton).hton.unpack1("H*") == addr_hex
  unless zone.nil?
    round = IPAddr.new("#{IPAddr.new_ntoh([addr_hex].pack('H*'))}%#{zone}")
    raise "#{record_id}: 区域回读不一致" unless round.zone_id == "%#{zone}"
  end

  core = {
    "addr_bytes_hex" => addr_hex,
    "prefix_len" => prefix_len, # 缺失即 null, 不补
    "zone_id" => zone           # 缺失即 null, 不补
  }
  {
    "schema" => SCHEMA,
    "record_id" => record_id,
    "source_format" => source_format,
    "source_raw" => raw,
    **core,
    "link_local" => ip.link_local?,
    "evidence_sha256" => Digest::SHA256.hexdigest(JSON.generate(core.sort.to_h))
  }
end

def replay(input_path)
  doc = JSON.parse(File.read(input_path))
  doc.fetch("records").map do |rec|
    id = rec.fetch("record_id")
    raw = rec.fetch("source_raw")
    case rec.fetch("source_format")
    when "legacy-text-v2"  then replay_legacy_text(id, raw)
    when "legacy-bytes-v1" then replay_legacy_bytes(id, raw)
    else raise "#{id}: 未知旧格式"
    end
  end
end

def canonical_json(records)
  JSON.pretty_generate(records.map { |r| r.sort.to_h }) + "\n"
end

def reviewer_report(records)
  lines = []
  lines << "复核报告 (每条字段标注可确认来源)"
  lines << "=" * 60
  records.each do |r|
    lines << ""
    lines << "#{r['record_id']}  原值: #{r['source_raw']}  (#{r['source_format']})"
    lines << "  addr_bytes_hex = #{r['addr_bytes_hex']}   [库可确认: new_ntoh/hton 回读一致]"
    lines << "  prefix_len     = #{r['prefix_len'].inspect}   [#{r['prefix_len'] ? '库可确认: 数值合法且未参与掩码' : '原采集记录缺失, 库无从推断, 保持 null'}]"
    lines << "  zone_id        = #{r['zone_id'].inspect}   [#{r['zone_id'] ? '库可确认: 字符串可回读; 但它指向哪个接口/范围, 依赖原采集记录' : '原采集记录缺失, 库无从推断, 保持 null'}]"
    lines << "  link_local     = #{r['link_local'].inspect}   [库可确认: 位串落在 fe80::/10]"
    lines << "  evidence_sha256= #{r['evidence_sha256']}"
  end
  lines << ""
  lines << "注意: EV-2026-0001 与 EV-2026-0002 位串相同但区域不同;"
  lines << "IPAddr#== 忽略区域, 本约定以 (addr_bytes_hex, zone_id, prefix_len) 整体区分记录。"
  lines << "EV-2026-0003 与前两条位串相同, 但不得据此补出 zone_id/prefix_len。"
  lines.join("\n")
end

if __FILE__ == $PROGRAM_NAME
  input = ARGV[0] || File.join(__dir__, "legacy_records.json")
  records = replay(input)
  archive_path = File.join(__dir__, "archive.json")
  File.write(archive_path, canonical_json(records))
  puts reviewer_report(records)
  puts ""
  puts "归档已写入 #{archive_path}"
end
