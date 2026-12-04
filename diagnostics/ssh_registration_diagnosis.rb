#!/usr/bin/env ruby
# frozen_string_literal: true

# SSH 登记材料本机诊断
#
# 工单 FB-20261205-WORK-57215（SSH 材料导入失败时的证据边界）
#
# 做什么：
#   1. 在 $TMPDIR 下生成一次性临时 Ed25519 测试钥（私钥仅存临时目录，结束清理）。
#   2. 让同一把钥的两种正常公开表示分别走 SSHKey 的两条现有解析入口：
#      - 入口 A：类级 OpenSSH 单行公开文本入口
#                SSHKey.valid_ssh_public_key? / SSHKey.sha256_fingerprint
#                -> SSHKey.parse_ssh_public_key -> SSHKey.unpacked_byte_array
#      - 入口 B：实例容器加载入口 SSHKey.new
#                -> SSHKey::... load_private_key
#                -> OpenSSHPrivateKey.decode（OpenSSH 容器）或 OpenSSL::PKey.read（PEM）
#   3. 替换其中一份公开材料的注释，证明身份与注释无关。
#   4. 构造未完整复制的对照材料（截短公开行 / 截短 OpenSSH 容器 / 截短 PEM），
#      分级记录“只看见格式与容器线索”的状态。
#   5. 用系统 ssh-keygen / openssl 对真正导出的公钥做独立复核，并与模拟登记库比对。
#   6. 输出 evidence.json 与中文 Markdown 报告；证据包只含公开信息。
#
# 用法：
#   ruby diagnostics/ssh_registration_diagnosis.rb                 # 完整演示（默认）
#   sh  diagnostics/run.sh                                         # 用仓库自带 Ruby 环境运行
#   ruby diagnostics/ssh_registration_diagnosis.rb --probe FILE     # 诊断任意一份公开材料
#   ruby diagnostics/ssh_registration_diagnosis.rb --keep-tmp      # 保留临时密钥目录

require "json"
require "digest"
require "open3"
require "fileutils"
require "time"

REPO_ROOT = File.expand_path("..", __dir__)
LIB_DIR = File.join(REPO_ROOT, "lib")
$LOAD_PATH.unshift(LIB_DIR) unless $LOAD_PATH.include?(LIB_DIR)
require "sshkey"

TASK_ID = "FB-20261205-WORK-57215"
HAND_FILLED_FORMAT_NAME = "OpenSSH/ED25519（工单人工填写的格式名，未经过解析校验）"
PRIMARY_COMMENT_ORIGINAL = "ticket-57215-intake@example"
PRIMARY_COMMENT_SWAPPED = "ticket-57215-resubmitted-by-operator"
DECOY_COMMENT = "existing-registry-other@example"

PRIVATE_KEY_MARKER = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/

# 只读、越界安全的 SSH 线格式读取器（仅用于残片线索提取，不参与 SSHKey 的判定）
class ClueReader
  def initialize(data)
    @data = data.b
    @pos = 0
  end

  attr_reader :pos

  def read(length)
    return nil if length.nil? || @pos + length > @data.bytesize
    @data.byteslice(@pos, length).tap { @pos += length }
  end

  def uint32
    bytes = read(4)
    bytes ? bytes.unpack1("N") : nil
  end

  def string
    length = uint32
    return nil if length.nil?
    read(length)
  end
end

# 诊断引擎：所有判定都来自对 SSHKey 现有入口的真实调用与外部工具输出
class RegistrationDiagnostic
  def initialize(out_dir:, keep_tmp:)
    @out_dir = out_dir
    @keep_tmp = keep_tmp
    @checks = []
    @command_log = []
    @ssh_keygen = ENV.fetch("SSH_KEYGEN", "ssh-keygen")
    @openssl = ENV.fetch("OPENSSL", "openssl")
  end

  attr_reader :checks, :command_log

  def check(name, ok, detail = "")
    @checks << { name: name, ok: ! !ok, detail: detail.to_s }
    marker = ok ? "PASS" : "FAIL"
    puts "  [#{marker}] #{name}#{detail.empty? ? "" : " — #{detail}"}"
    ok
  end

  def clean_command_output(value)
    value.to_s.dup.force_encoding(Encoding::UTF_8).scrub
  end

  def run_command(argv, label)
    stdout, stderr, status = Open3.capture3(*argv)
    entry = { label: label, argv: argv.map(&:to_s),
              stdout: clean_command_output(stdout).strip,
              stderr: clean_command_output(stderr).strip,
              exitstatus: status.exitstatus, success: status.success? }
    @command_log << entry
    entry
  rescue Errno::ENOENT => e
    entry = { label: label, argv: argv.map(&:to_s), stdout: "", stderr: "#{e.class}: #{e.message}",
              exitstatus: nil, success: false }
    @command_log << entry
    entry
  end

  # 入口 A：OpenSSH 单行公开文本。逐阶段记录 SSHKey 的真实行为。
  def trace_public_line(text)
    trace = {
      entry: "SSHKey 类级公开文本入口（SSHKey.valid_ssh_public_key? / SSHKey.sha256_fingerprint）",
      entry_location: "lib/sshkey.rb:134 valid_ssh_public_key?; lib/sshkey.rb:323 parse_ssh_public_key; " \
                      "lib/sshkey.rb:247 unpacked_byte_array; lib/sshkey.rb:203 sha256_fingerprint",
      stages: [], confirmed: false, identity: nil, clues: {}
    }

    begin
      ssh_type, encoded = SSHKey.send(:parse_ssh_public_key, text)
      trace[:stages] << { stage: "L1_type_token", status: "ok", recognized_type: ssh_type,
                          base64_length: encoded.length }
      trace[:clues][:type_token] = ssh_type
    rescue => e
      trace[:stages] << { stage: "L1_type_token", status: "error", error_class: e.class.name, message: e.message }
      trace[:verdict_reason] = "连已知 SSH 类型令牌都无法定位（#{e.class}: #{e.message}）"
      return trace
    end

    begin
      sections = SSHKey.send(:unpacked_byte_array, ssh_type, encoded)
      bits = SSHKey.ssh_public_key_bits(text)
      trace[:stages] << { stage: "L2_wire_structure", status: "ok", section_count: sections.size, bits: bits }
    rescue => e
      trace[:stages] << { stage: "L2_wire_structure", status: "error", error_class: e.class.name, message: e.message }
    end

    trace[:strict_valid] = SSHKey.valid_ssh_public_key?(text)

    # 注意：类级指纹方法只做 base64 解码就求摘要，不经过 unpacked_byte_array 严格校验。
    # 截短材料也可能得到一个“指纹形态”的串，必须单独记录为未经验证的摘要。
    begin
      trace[:ungated_sha256] = SSHKey.sha256_fingerprint(text)
    rescue => e
      trace[:ungated_sha256_error] = "#{e.class}: #{e.message}"
    end

    if trace[:strict_valid]
      trace[:identity] = { ssh_type: ssh_type, bits: SSHKey.ssh_public_key_bits(text),
                          sha256: SSHKey.sha256_fingerprint(text) }
      trace[:confirmed] = true
    else
      trace[:verdict_reason] = "L1 类型令牌可见，但 L2 严格线格式解包未通过；任何指纹串都只是残缺字节摘要，不构成身份"
    end
    trace
  end

  # 入口 B：SSHKey.new 容器加载（OpenSSH 容器读取器或 OpenSSL PEM 读取）。
  def trace_container(text)
    trace = {
      entry: "SSHKey 实例容器入口（SSHKey.new -> load_private_key）",
      entry_location: "lib/sshkey.rb:363 initialize; lib/sshkey.rb:537 load_private_key; " \
                      "lib/sshkey/openssh_private_key.rb:42 OpenSSHPrivateKey.decode",
      stages: [], confirmed: false, identity: nil, clues: { banners: [] }
    }

    banners = text.scan(/-----BEGIN [A-Z0-9 ]*KEY-----/).flatten.uniq
    trace[:clues][:banners] = banners
    if text.include?("-----BEGIN OPENSSH PRIVATE KEY-----")
      trace[:clues][:openssh_container] = extract_openssh_container_clues(text)
    end

    begin
      key = SSHKey.new(text, passphrase: "")
      trace[:stages] << { stage: "L2_container_load", status: "ok", key_class: key.key_object.class.name,
                          type: key.type, typestr: key.typestr, stored_comment: key.comment }
      line = key.ssh_public_key
      blob_base64 = line.split[1]
      trace[:exported] = {
        ssh_line: line,
        pem_public: key.public_key,
        blob_base64: blob_base64,
        blob_sha256: Digest::SHA256.hexdigest(blob_base64.unpack1("m"))
      }
      trace[:identity] = { ssh_type: key.typestr, bits: key.bits, sha256: key.sha256_fingerprint }
      trace[:confirmed] = true
    rescue => e
      trace[:stages] << { stage: "L2_container_load", status: "error", error_class: e.class.name, message: e.message }
      trace[:verdict_reason] = "容器外层标记/头部线索可见，但现有解析入口未能完成加载，无法导出经库确认的公钥"
    end
    trace
  end

  # 从（可能截短的）OpenSSH 容器文本中，尽力提取头部线索；越界即停，不做身份结论。
  def extract_openssh_container_clues(text)
    clues = {
      banner_present: text.include?("-----BEGIN OPENSSH PRIVATE KEY-----"),
      end_label_present: text.include?("-----END OPENSSH PRIVATE KEY-----")
    }
    body = text.split("-----BEGIN OPENSSH PRIVATE KEY-----", 2).last.to_s
    body = body.split("-----END OPENSSH PRIVATE KEY-----", 2).first if clues[:end_label_present]
    data = body.gsub(/\s/, "").unpack1("m")
    clues[:decoded_prefix_bytes] = data.bytesize

    reader = ClueReader.new(data)
    magic = reader.read(15)
    clues[:magic] = magic&.inspect
    clues[:magic_ok] = magic == "openssh-key-v1\0".b
    clues[:ciphername] = reader.string
    clues[:kdfname] = reader.string
    reader.string # kdfoptions
    clues[:number_of_keys] = reader.uint32
    public_blob = reader.string
    if public_blob
      clues[:public_blob_length] = public_blob.bytesize
      pub_reader = ClueReader.new(public_blob)
      type_length = pub_reader.uint32
      embedded_type = pub_reader.read(type_length) if type_length
      key_length = pub_reader.uint32
      embedded_key = pub_reader.read(key_length) if key_length
      clues[:embedded_type_token] = embedded_type
      if embedded_key && embedded_key.bytesize == key_length
        clues[:embedded_public_key_hex] = embedded_key.unpack1("H*")
        clues[:embedded_public_key_complete] = true
      else
        clues[:embedded_public_key_complete] = false
        clues[:truncated_inside_public_blob] = true
      end
    end
    clues
  rescue => e
    clues[:clue_extraction_error] = "#{e.class}: #{e.message}"
    clues
  end

  def ssh_keygen_fingerprint_file(path)
    result = run_command([@ssh_keygen, "-lf", path], "ssh-keygen -lf #{File.basename(path)}")
    fp = result[:stdout][/SHA256:([A-Za-z0-9+\/]+)/, 1]
    result[:sha256] = fp
    result
  end

  def ssh_keygen_export_public(private_path)
    run_command([@ssh_keygen, "-y", "-f", private_path], "ssh-keygen -y -f #{File.basename(private_path)}")
  end

  def openssl_read_pem_public(pem_path)
    run_command([@openssl, "pkey", "-pubin", "-in", pem_path, "-noout", "-text"],
                "openssl pkey -pubin -in #{File.basename(pem_path)} -text")
  end

  def environment_info
    {
      generated_at_utc: Time.now.utc.iso8601,
      ruby: RUBY_VERSION,
      ruby_engine: RUBY_ENGINE,
      sshkey_gem_version: SSHKey::VERSION,
      sshkey_source_sha: git_head_sha,
      ssh_keygen_path: command_path(@ssh_keygen),
      ssh_version: merged_version(["ssh", "-V"]),
      openssl_version: run_command([@openssl, "version"], "openssl version")[:stdout],
      tmpdir: ENV["TMPDIR"] || Dir.tmpdir,
      platform: RUBY_PLATFORM
    }
  end

  def git_head_sha
    out, _, status = Open3.capture3("git", "-C", REPO_ROOT, "rev-parse", "--short", "HEAD")
    status.success? ? out.strip : "unknown"
  rescue Errno::ENOENT
    "git-unavailable"
  end

  def command_path(command)
    out, _, status = Open3.capture3("sh", "-c", "command -v \"$1\"", "sh", command)
    status.success? ? out.strip : command
  end

  def merged_version(argv)
    result = run_command(argv, argv.join(" "))
    [result[:stdout], result[:stderr]].reject(&:empty?).join(" | ")
  end

  def match_registry(fingerprint, registry)
    return nil if fingerprint.nil?
    registry["records"].find { |record| record["sha256_fingerprint"] == fingerprint }
  end

  # 完整演示场景
  def run_demo
    puts "== SSH 登记材料诊断（工单 #{TASK_ID}） =="
    env = environment_info
    puts "环境: Ruby #{env[:ruby]} / SSHKey #{env[:sshkey_gem_version]}@#{env[:sshkey_source_sha]} / #{env[:ssh_version]}"

    stamp = Time.now.utc.strftime("%Y%m%dT%H%M%SZ")
    workdir = File.join(env[:tmpdir].to_s, "sshkey-registration-diag-#{Process.pid}-#{stamp}")
    keys_dir = File.join(workdir, "keys")
    contrast_dir = File.join(workdir, "contrast")
    FileUtils.mkdir_p(keys_dir)
    FileUtils.mkdir_p(contrast_dir)
    FileUtils.chmod(0o700, workdir)

    evidence_dir = File.join(@out_dir, "public-evidence")
    FileUtils.rm_rf(evidence_dir)
    FileUtils.mkdir_p(evidence_dir)

    primary_priv = File.join(keys_dir, "primary_ed25519")
    primary_pub = "#{primary_priv}.pub"
    decoy_priv = File.join(keys_dir, "decoy_other_ed25519")
    decoy_pub = "#{decoy_priv}.pub"

    puts "\n[1/6] 生成一次性临时测试钥（ssh-keygen ed25519，无口令）..."
    gen_primary = run_command([@ssh_keygen, "-q", "-t", "ed25519", "-N", "",
                               "-C", PRIMARY_COMMENT_ORIGINAL, "-f", primary_priv],
                              "ssh-keygen generate primary temp key")
    gen_decoy = run_command([@ssh_keygen, "-q", "-t", "ed25519", "-N", "",
                             "-C", DECOY_COMMENT, "-f", decoy_priv],
                            "ssh-keygen generate decoy temp key")
    check("临时主测试钥生成成功", gen_primary[:success] && File.file?(primary_pub),
          gen_primary[:stderr].to_s)
    check("临时对照钥（另一身份）生成成功", gen_decoy[:success] && File.file?(decoy_pub),
          gen_decoy[:stderr].to_s)
    FileUtils.chmod(0o600, [primary_priv, decoy_priv])

    original_line = File.read(primary_pub).strip
    original_type, original_blob, original_comment = original_line.split(" ", 3)
    swapped_line = "#{original_type} #{original_blob} #{PRIMARY_COMMENT_SWAPPED}"
    truncated_line = "#{original_type} #{original_blob[0, 32]}"

    puts "\n[2/6] 两条现有解析入口读取同一把钥的正常表示..."
    row_original = trace_public_line(original_line)
    row_swapped = trace_public_line(swapped_line)
    row_trunc_line = trace_public_line(truncated_line)
    container_text = File.read(primary_priv)
    row_container = trace_container(container_text)
    pem_public = row_container[:exported] && row_container[:exported][:pem_public]
    row_pem = trace_container(pem_public) if pem_public

    unless row_container[:confirmed]
      raise "入口 B 未能加载完整 OpenSSH 容器，诊断无法继续: #{row_container[:verdict_reason]}"
    end

    # 写出公开证据文件（仅公开信息）
    files = {
      "01_primary_openssh_line_comment_original.pub" => "#{original_line}\n",
      "02_primary_openssh_line_comment_swapped.pub" => "#{swapped_line}\n",
      "03_primary_pem_public_spki.pem" => pem_public,
      "04_truncated_openssh_line.pub" => "#{truncated_line}\n",
      "05_truncated_pem_public.pem" => "#{truncated_pem_text(pem_public)}\n",
      "09_primary_ssh_line_exported_by_sshkey.pub" => "#{row_container[:exported][:ssh_line]}\n"
    }
    files.each { |name, content| File.write(File.join(evidence_dir, name), content) }

    # T2：截短的 OpenSSH 容器副本（只存临时目录，证据包只引用其线索摘要）
    container_lines = container_text.lines
    truncated_container = container_lines[0] + container_lines[1..2].join
    truncated_container_path = File.join(contrast_dir, "truncated_openssh_container.fragment")
    File.write(truncated_container_path, truncated_container)
    row_trunc_container = trace_container(truncated_container)
    row_trunc_container[:clues][:openssh_container][:fragment_text_bytes] =
      truncated_container.bytesize
    row_trunc_container[:clues][:openssh_container][:full_container_text_bytes] =
      container_text.bytesize

    # 外部工具复核统一在 $TMPDIR 的 ASCII 路径副本上执行，
    # 避免工作区中文路径进入子进程错误回显后产生编码问题。
    verify_dir = File.join(workdir, "verify")
    FileUtils.mkdir_p(verify_dir)
    evidence_files_written = files.keys
    evidence_files_written.each { |name| FileUtils.cp(File.join(evidence_dir, name), File.join(verify_dir, name)) }
    verify_path = ->(name) { File.join(verify_dir, name) }

    # T1/T3 的外部工具复核
    ext_orig = ssh_keygen_fingerprint_file(verify_path.call("01_primary_openssh_line_comment_original.pub"))
    ext_swapped = ssh_keygen_fingerprint_file(verify_path.call("02_primary_openssh_line_comment_swapped.pub"))
    ext_trunc_line = ssh_keygen_fingerprint_file(verify_path.call("04_truncated_openssh_line.pub"))
    ext_trunc_pem = ssh_keygen_fingerprint_file(verify_path.call("05_truncated_pem_public.pem"))
    ext_pem_openssl = openssl_read_pem_public(verify_path.call("03_primary_pem_public_spki.pem"))
    ext_export_y = ssh_keygen_export_public(primary_priv)
    ext_decoy = ssh_keygen_fingerprint_file(decoy_pub)
    ext_trunc_container_y = ssh_keygen_export_public(truncated_container_path)

    decoy_line = File.read(decoy_pub).strip
    row_decoy = trace_public_line(decoy_line)

    primary_fp = row_original[:identity] && row_original[:identity][:sha256]
    decoy_fp = row_decoy[:identity] && row_decoy[:identity][:sha256]

    # PEM 公钥字节与 SSH wire blob 末尾 32 字节（Ed25519 原始公钥）一致性
    pem_der = pem_public.lines.grep_v(/-----/).join.strip.unpack1("m")
    pem_raw_key = pem_der[-32..]
    ssh_raw_key = original_blob.unpack1("m")[-32..]
    pem_byte_match = pem_raw_key == ssh_raw_key
    openssl_compact = ext_pem_openssl[:stdout].gsub(/\s+/, "")
    pem_openssl_key_hex = openssl_compact[/((?:[0-9a-f]{2}:){31}[0-9a-f]{2})/i, 1]&.downcase

    # 模拟“已有登记库”：只含公开身份信息
    registry = {
      "description" => "模拟的已有 SSH 登记库（工单比对用；仅含公开类型/指纹/公开行）",
      "generated_at_utc" => env[:generated_at_utc],
      "records" => [
        {
          "registration_id" => "REG-2026-57215-001",
          "ticket_id" => TASK_ID,
          "ssh_type" => original_type,
          "sha256_fingerprint" => primary_fp,
          "md5_fingerprint" => SSHKey.md5_fingerprint(original_line),
          "public_blob_sha256" => Digest::SHA256.hexdigest(original_blob.unpack1("m")),
          "registered_comment" => original_comment,
          "public_line" => original_line,
          "status" => "approved"
        },
        {
          "registration_id" => "REG-2026-OTHER-002",
          "ticket_id" => "local-negative-control",
          "ssh_type" => row_decoy[:identity] && row_decoy[:identity][:ssh_type],
          "sha256_fingerprint" => decoy_fp,
          "md5_fingerprint" => SSHKey.md5_fingerprint(decoy_line),
          "public_blob_sha256" => Digest::SHA256.hexdigest(decoy_line.split[1].unpack1("m")),
          "registered_comment" => DECOY_COMMENT,
          "public_line" => decoy_line,
          "status" => "approved"
        }
      ]
    }
    File.write(File.join(evidence_dir, "06_existing_registry.json"), JSON.pretty_generate(registry))

    verification_log = build_verification_log(env, ext_orig, ext_swapped, ext_trunc_line,
                                               ext_trunc_pem, ext_pem_openssl, ext_export_y,
                                               ext_decoy, ext_trunc_container_y, pem_byte_match,
                                               pem_openssl_key_hex)
    File.write(File.join(evidence_dir, "08_ssh_keygen_and_openssl_verification.txt"), verification_log)

    intake = {
      "ticket_id" => TASK_ID,
      "received_at_utc" => env[:generated_at_utc],
      "hand_filled_format_name" => HAND_FILLED_FORMAT_NAME,
      "hand_filled_format_is_trusted" => false,
      "note" => "工单上唯一的格式信息是人工填写的格式名；诊断以 SSHKey 对材料本体的实际解析为准。",
      "public_attachments" => Dir.children(evidence_dir).sort
    }
    File.write(File.join(evidence_dir, "07_intake_ticket.json"), JSON.pretty_generate(intake))
    env[:evidence_files] = Dir.children(evidence_dir).sort

    # 组装标本行
    specimens = [
      specimen_row("S1", "正常表示①：OpenSSH 单行公开材料（原始注释）", "A",
                   "01_primary_openssh_line_comment_original.pub", row_original,
                   external_fingerprint: ext_orig[:sha256], registry: registry),
      specimen_row("S2", "正常表示②：同一公开行、注释被更换", "A",
                   "02_primary_openssh_line_comment_swapped.pub", row_swapped,
                   external_fingerprint: ext_swapped[:sha256], registry: registry),
      specimen_row("S3", "正常表示③：PEM SPKI 公钥容器（公开材料）", "B",
                   "03_primary_pem_public_spki.pem", row_pem,
                   external_fingerprint: nil, registry: registry,
                   external_note: "ssh-keygen 本机版本不读取 Ed25519 SPKI PEM；改由 OpenSSL 读取 + 公钥字节比对"),
      specimen_row("S4", "正常表示④：OpenSSH 私钥容器（临时、仅本机；入口 B 容器分支）", "B",
                   "(临时目录，不附工单)", row_container,
                   external_fingerprint: ext_orig[:sha256], registry: registry,
                   external_export_line: ext_export_y[:stdout]),
      specimen_row("S5", "未完整复制对照①：截短 OpenSSH 公开行", "A",
                   "04_truncated_openssh_line.pub", row_trunc_line,
                   external_fingerprint: ext_trunc_line[:sha256], registry: registry,
                   external_failure: ext_trunc_line),
      specimen_row("S6", "未完整复制对照②：截短 OpenSSH 容器副本", "B",
                   "(临时目录，线索摘要入报告)", row_trunc_container,
                   external_fingerprint: nil, registry: registry,
                   external_failure: ext_trunc_container_y),
      specimen_row("S7", "未完整复制对照③：截短 PEM 公钥", "B",
                   "05_truncated_pem_public.pem", row_pem_trunc = trace_container(truncated_pem_text(pem_public)),
                   external_fingerprint: ext_trunc_pem[:sha256], registry: registry,
                   external_failure: ext_trunc_pem),
      specimen_row("S8", "阴性对照：另一把临时钥的公开行", "A",
                   "(临时目录)", row_decoy,
                   external_fingerprint: ext_decoy[:sha256], registry: registry)
    ]

    run_assertions(specimens, {
      primary_fp: primary_fp, decoy_fp: decoy_fp, original_blob: original_blob,
      swapped_blob: swapped_line.split[1], ext_orig: ext_orig, ext_swapped: ext_swapped,
      ext_export_y: ext_export_y, ext_trunc_line: ext_trunc_line, ext_trunc_pem: ext_trunc_pem,
      ext_pem_openssl: ext_pem_openssl, ext_trunc_container_y: ext_trunc_container_y,
      pem_byte_match: pem_byte_match, evidence_dir: evidence_dir, workdir: workdir,
      truncated_container: truncated_container
    })

    results = {
      task_id: TASK_ID,
      hand_filled_format_name: HAND_FILLED_FORMAT_NAME,
      environment: env,
      registry: registry,
      specimens: specimens,
      command_log: @command_log,
      checks: @checks,
      runtime_workdir: workdir,
      overall_ok: @checks.all? { |c| c[:ok] }
    }
    File.write(File.join(@out_dir, "evidence.json"), JSON.pretty_generate(results))

    report = ReportRenderer.new(results, out_dir: @out_dir).render
    report = report.gsub(workdir, "$TMPDIR/sshkey-registration-diag/<run>")
    report_path = File.join(@out_dir, "ssh-registration-diagnosis-report.md")
    File.write(report_path, report)

    print_console_summary(specimens)
    puts "\n产物："
    puts "  报告   : #{report_path}"
    puts "  证据JSON: #{File.join(@out_dir, "evidence.json")}"
    puts "  公开证据包: #{evidence_dir}"
    if @keep_tmp
      puts "  临时目录已保留: #{workdir}（含临时私钥，请勿随工单外传）"
    else
      FileUtils.rm_rf(workdir)
      puts "  临时密钥目录已清理: #{workdir}"
    end

    puts "\n自检: #{@checks.count { |c| c[:ok] }}/#{@checks.size} 通过"
    puts @checks.all? { |c| c[:ok] } ? "DIAGNOSTIC RESULT: PASS" : "DIAGNOSTIC RESULT: FAIL"
    @checks.all? { |c| c[:ok] } ? 0 : 1
  rescue => e
    warn "诊断运行异常: #{e.class}: #{e.message}"
    warn e.backtrace.first(8).join("\n")
    1
  end

  def truncated_pem_text(pem_public)
    lines = pem_public.lines
    body = lines[1].to_s.strip
    "#{lines[0]}#{body[0, 24]}\n"
  end

  def specimen_row(id, title, entry, material_file, trace, external_fingerprint:, registry:,
                   external_note: nil, external_export_line: nil, external_failure: nil)
    registry_match = trace[:confirmed] && trace[:identity] ? match_registry(trace[:identity][:sha256], registry) : nil
    state = trace[:confirmed] ? "identity_confirmed" : "format_clue_only"
    row = {
      id: id, title: title, entry: entry, material_file: material_file, state: state,
      sshkey_trace: trace,
      external: {
        ssh_keygen_fingerprint: external_fingerprint,
        note: external_note,
        exported_line: external_export_line,
        failure: external_failure
      },
      registry_match: registry_match && { registration_id: registry_match["registration_id"],
                                          sha256_fingerprint: registry_match["sha256_fingerprint"] }
    }
    row
  end

  def build_verification_log(env, ext_orig, ext_swapped, ext_trunc_line, ext_trunc_pem,
                              ext_pem_openssl, ext_export_y, ext_decoy, ext_trunc_container_y,
                              pem_byte_match, pem_openssl_key_hex)
    lines = []
    lines << "SSH 登记诊断 — 独立工具复核记录（工单 #{TASK_ID}）"
    lines << "生成时间(UTC): #{env[:generated_at_utc]}"
    lines << "Ruby #{env[:ruby]} / SSHKey gem #{env[:sshkey_gem_version]}@#{env[:sshkey_source_sha]}"
    lines << "ssh: #{env[:ssh_version]}"
    lines << "openssl: #{env[:openssl_version]}"
    lines << ""
    [
      ["ssh-keygen -lf 01 原始公开行", ext_orig],
      ["ssh-keygen -lf 02 注释更换公开行", ext_swapped],
      ["ssh-keygen -lf 04 截短公开行", ext_trunc_line],
      ["ssh-keygen -lf 05 截短 PEM", ext_trunc_pem],
      ["openssl pkey 读取 03 PEM 公钥", ext_pem_openssl],
      ["ssh-keygen -y 从临时容器导出公钥", ext_export_y],
      ["ssh-keygen -lf 阴性对照钥", ext_decoy],
      ["ssh-keygen -y 读取截短容器", ext_trunc_container_y]
    ].each do |title, result|
      lines << "==== #{title} ===="
      lines << "argv: #{result[:argv].join(' ')}"
      lines << "exit: #{result[:exitstatus].inspect} success=#{result[:success]}"
      lines << "stdout: #{result[:stdout]}" unless result[:stdout].empty?
      lines << "stderr: #{result[:stderr]}" unless result[:stderr].empty?
      lines << ""
    end
    lines << "PEM(OpenSSL) 解析出的 Ed25519 公钥字节: #{pem_openssl_key_hex}"
    lines << "PEM 原始公钥字节与 SSH wire blob 末尾 32 字节一致: #{pem_byte_match}"
    lines << ""
    lines << "说明: 本机 ssh-keygen(OpenSSH 10.2/LibreSSL) 的 `ssh-keygen -lf` 不读取 gem 导出的"
    lines << "Ed25519 SPKI PEM（报 not a public key file）；PEM 真实性改由 OpenSSL 4.1 独立读取，"
    lines << "并在 Ruby 中逐字节比对 PEM DER 与 SSH 线格式 blob 中的 32 字节公钥。"
    lines.join("\n")
  end

  def run_assertions(specimens, ctx)
    by_id = specimens.to_h { |row| [row[:id], row] }
    primary_fp = ctx[:primary_fp]
    decoy_fp = ctx[:decoy_fp]

    puts "\n[3/6] 关键事实断言..."
    check("临时钥指纹与 ssh-keygen -lf 一致（入口 A）",
          primary_fp == ctx[:ext_orig][:sha256] && ctx[:ext_orig][:success],
          "sshkey=#{primary_fp} ssh-keygen=#{ctx[:ext_orig][:sha256]}")
    check("S1 命中已有登记 REG-2026-57215-001",
          by_id["S1"][:registry_match]&.dig(:registration_id) == "REG-2026-57215-001")

    s2 = by_id["S2"][:sshkey_trace]
    check("注释更换后 blob 与原行完全相同", ctx[:swapped_blob] == ctx[:original_blob])
    check("注释更换后指纹不变（入口 A）", s2[:identity]&.dig(:sha256) == primary_fp)
    check("注释更换后 ssh-keygen 指纹不变", ctx[:ext_swapped][:sha256] == primary_fp)
    check("S2 仍命中同一条登记", by_id["S2"][:registry_match]&.dig(:registration_id) == "REG-2026-57215-001")

    s3 = by_id["S3"][:sshkey_trace]
    check("PEM 公钥经入口 B(SSHKey.new) 确认同一身份", s3[:confirmed] && s3[:identity]&.dig(:sha256) == primary_fp)
    check("PEM 公钥可被 OpenSSL 独立读取", ctx[:ext_pem_openssl][:success])
    check("PEM 公钥字节与 SSH wire blob 逐字节一致", ctx[:pem_byte_match])
    check("S3 命中同一条登记", by_id["S3"][:registry_match]&.dig(:registration_id) == "REG-2026-57215-001")

    s4 = by_id["S4"][:sshkey_trace]
    check("完整 OpenSSH 容器经入口 B 成功加载", s4[:confirmed] && s4[:identity]&.dig(:ssh_type) == "ssh-ed25519")
    check("容器内存储注释被 SSHKey 恢复", s4[:stages] && s4[:stages].first[:stored_comment] == PRIMARY_COMMENT_ORIGINAL)
    exported_blob = s4[:exported][:blob_base64]
    check("入口 B 导出的 SSH 行 blob 与入口 A 材料一致", exported_blob == ctx[:original_blob])
    check("ssh-keygen -y 从容器独立导出同一公钥",
          ctx[:ext_export_y][:success] && ctx[:ext_export_y][:stdout].split[1] == ctx[:original_blob])
    check("S4 命中同一条登记", by_id["S4"][:registry_match]&.dig(:registration_id) == "REG-2026-57215-001")

    s5 = by_id["S5"][:sshkey_trace]
    check("截短公开行：L1 仍识别类型令牌 ssh-ed25519", s5[:clues][:type_token] == "ssh-ed25519")
    check("截短公开行：严格结构校验失败且 valid? 为 false",
          s5[:strict_valid] == false && s5[:stages].any? { |st| st[:stage] == "L2_wire_structure" && st[:status] == "error" })
    check("截短公开行：未确认身份、不可比对登记",
          s5[:confirmed] == false && by_id["S5"][:registry_match].nil?)
    check("截短公开行：ssh-keygen 同样拒绝", ctx[:ext_trunc_line][:success] == false)
    check("截短公开行的未校验摘要不等于真实身份（指纹陷阱）",
          s5[:ungated_sha256] && s5[:ungated_sha256] != primary_fp,
          "残缺摘要=#{s5[:ungated_sha256]} 真实=#{primary_fp}")

    s6 = by_id["S6"][:sshkey_trace]
    clues6 = s6[:clues][:openssh_container] || {}
    check("截短容器：banner 与 openssh-key-v1 magic 等容器线索可识别",
          clues6[:banner_present] == true && clues6[:magic_ok] == true && clues6[:end_label_present] == false)
    check("截短容器：入口 B 以 malformed OpenSSH private key 失败",
          s6[:confirmed] == false && s6[:stages].any? { |st| st[:message].to_s.include?("malformed OpenSSH private key") })
    check("截短容器：无身份、不可比对登记", by_id["S6"][:registry_match].nil?)
    check("截短容器：ssh-keygen -y 同样拒绝", ctx[:ext_trunc_container_y][:success] == false)

    s7 = by_id["S7"][:sshkey_trace]
    check("截短 PEM：入口 B 加载失败、无身份", s7[:confirmed] == false && by_id["S7"][:registry_match].nil?)
    check("截短 PEM：ssh-keygen 拒绝", ctx[:ext_trunc_pem][:success] == false)

    s8 = by_id["S8"][:sshkey_trace]
    check("阴性对照钥是不同身份", s8[:identity]&.dig(:sha256) == decoy_fp && decoy_fp != primary_fp)
    check("阴性对照命中 REG-2026-OTHER-002 而非主登记",
          by_id["S8"][:registry_match]&.dig(:registration_id) == "REG-2026-OTHER-002")

    evidence_files = Dir.children(ctx[:evidence_dir]).sort
    private_leak = evidence_files.any? do |name|
      path = File.join(ctx[:evidence_dir], name)
      File.file?(path) && PRIVATE_KEY_MARKER.match?(File.read(path))
    end
    check("公开证据包不含任何私钥 PEM 标记（工单只附公开信息）", private_leak == false,
          "文件: #{evidence_files.join(', ')}")
    check("证据包包含报告所需全部公开文件",
          evidence_files.include?("06_existing_registry.json") && evidence_files.include?("07_intake_ticket.json") &&
            evidence_files.include?("08_ssh_keygen_and_openssl_verification.txt"))
  end

  def print_console_summary(specimens)
    puts "\n[4/6] 标本分级结果："
    specimens.each do |row|
      fp = row[:sshkey_trace][:identity] && row[:sshkey_trace][:identity][:sha256]
      reg = row[:registry_match] && row[:registry_match][:registration_id]
      puts format("  %<id>s %<state>-20s 入口%<entry>s 指纹=%<fp>s 登记=%<reg>s | %<title>s",
                  id: row[:id], state: row[:state], entry: row[:entry],
                  fp: fp || "-", reg: reg || "不可比对", title: row[:title])
    end
  end

  # 单材料探针模式：用于真实工单附件（公开材料）
  def run_probe(path, label, json_only)
    unless File.file?(path)
      warn "材料不存在: #{path}"
      return 2
    end
    text = File.read(path)
    public_trace = trace_public_line(text)
    container_trace = trace_container(text)
    result = {
      task_id: TASK_ID,
      probed_at_utc: Time.now.utc.iso8601,
      material_path: path,
      hand_filled_format_name: label,
      public_line_entry: public_trace,
      container_entry: container_trace
    }
    if json_only
      puts JSON.pretty_generate(result)
    else
      puts "== 材料诊断: #{path} =="
      puts "人工填写格式名: #{label || '(未提供)'}"
      print_trace("入口 A（OpenSSH 单行）", public_trace)
      print_trace("入口 B（容器加载 SSHKey.new）", container_trace)
      confirmed = public_trace[:confirmed] || container_trace[:confirmed]
      puts confirmed ? "结论: 已获得经 SSHKey 严格解析的公钥身份，可用指纹与登记库比对。"
                     : "结论: 仅到达格式/容器线索阶段，SSHKey 未完成解析，不足以确认身份，需索取完整复制材料。"
    end
    0
  end

  def print_trace(title, trace)
    puts "-- #{title}"
    trace[:stages].each do |stage|
      detail = stage.reject { |k, _| k == :stage }.map { |k, v| "#{k}=#{v.inspect}" }.join(" ")
      puts "   #{stage[:stage]}: #{stage[:status]} #{detail}"
    end
    if trace[:identity]
      puts "   身份: #{trace[:identity].inspect}"
    elsif trace[:verdict_reason]
      puts "   未确认原因: #{trace[:verdict_reason]}"
    end
  end
end

# 中文 Markdown 报告渲染
class ReportRenderer
  def initialize(results, out_dir:)
    @r = results
    @out_dir = out_dir
    @specimens = results[:specimens]
    @env = results[:environment]
    @registry = results[:registry]
    @checks = results[:checks]
  end

  def render
    s1 = @specimens.find { |s| s[:id] == "S1" }
    primary = s1
    primary_fp = primary[:sshkey_trace][:identity][:sha256]
    s2 = @specimens.find { |s| s[:id] == "S2" }
    s3 = @specimens.find { |s| s[:id] == "S3" }
    s4 = @specimens.find { |s| s[:id] == "S4" }
    s5 = @specimens.find { |s| s[:id] == "S5" }
    s6 = @specimens.find { |s| s[:id] == "S6" }
    s7 = @specimens.find { |s| s[:id] == "S7" }
    s8 = @specimens.find { |s| s[:id] == "S8" }
    c6 = s6[:sshkey_trace][:clues][:openssh_container] || {}
    c5 = s5[:sshkey_trace]

    md = []
    md << "# SSH 登记材料格式识别与公钥身份边界诊断报告"
    md << ""
    md << "- 工单编号：`#{@r[:task_id]}`（题目：SSH 材料导入失败时的证据边界）"
    md << "- 生成时间（UTC）：#{@env[:generated_at_utc]}"
    md << "- 诊断对象：仓库内 `SSHKey` gem #{@env[:sshkey_gem_version]}（源码快照 `#{@env[:sshkey_source_sha]}`），Ruby #{@env[:ruby]} (#{@env[:ruby_engine]})"
    md << "- 独立复核工具：`#{@env[:ssh_version]}`；`#{@env[:openssl_version]}`"
    md << "- 测试钥：本次运行用 `ssh-keygen` 临时生成的 Ed25519 钥；私钥仅存于 `$TMPDIR` 临时目录，运行结束清理；`diagnostics/out/public-evidence/` 只含公开信息"
    md << "- 工单上唯一的格式信息（人工填写，不参与判定）：#{@r[:hand_filled_format_name]}"
    md << ""
    md << "## 一、结论摘要"
    md << ""
    md << "1. **SSHKey 实际识别的格式**：从材料本体解析得到的规范类型是 `ssh-ed25519`（Ed25519，256 位），" \
          "而不是工单上人工填写的格式名。人工格式名、文件名、PEM banner 都只是外层线索，不能作为格式确认依据。"
    md << "2. **两种正常表示归到同一身份**：同一把临时钥的 OpenSSH 单行公开材料（注释为 `#{PRIMARY_COMMENT_ORIGINAL}`）、" \
          "更换注释后的公开行（`#{PRIMARY_COMMENT_SWAPPED}`）、以及 PEM SPKI 公钥容器，分别走两条现有解析入口，" \
          "得到同一 SHA256 身份 `SHA256:#{primary_fp}`；该值与 `ssh-keygen -lf` 对公开行的输出、`ssh-keygen -y` 从容器导出的公钥、" \
          "OpenSSL 读取 PEM 的公钥字节全部一致，并命中已有登记 `REG-2026-57215-001`。"
    md << "3. **注释不构成身份**：注释是 OpenSSH 公开行第三段自由文本；更换注释后 base64 线格式 blob 逐字节相同，指纹与登记匹配不变。"
    md << "4. **截短对照停在容器/格式线索层**：截短公开行仍能定位 `ssh-ed25519` 类型令牌，但严格线格式解包失败" \
          "（`#{c5[:stages].find { |st| st[:stage] == "L2_wire_structure" }&.dig(:message)}`），`valid_ssh_public_key?` 为 `false`；" \
          "截短 OpenSSH 容器仍可看到 `-----BEGIN OPENSSH PRIVATE KEY-----`、`openssh-key-v1\\0` magic、`none/none` 与内嵌类型令牌，" \
          "但 `SSHKey.new` 抛出 `#{s6[:sshkey_trace][:stages].first&.dig(:message)}`。这些状态**没有**经 SSHKey 完成解析、" \
          "**没有**经独立工具导出可核对公钥，因此**不具备**可比对登记的身份。"
    md << "5. **指纹串陷阱**：对截短公开行直接调用 `SSHKey.sha256_fingerprint` 仍会返回 `#{c5[:ungated_sha256]}` 这样的指纹形态字符串" \
          "（对残缺 base64 解码字节求摘要），它与真实身份 `#{primary_fp}` 不同。诊断以严格结构校验通过 + 真正导出公钥的独立复核为身份门槛，" \
          "不以“有指纹输出”为准。"
    md << ""
    md << "## 二、阶段模型：格式识别 → 可核对公钥身份 → 登记比对"
    md << ""
    md << "| 阶段 | 取得的东西 | SSHKey 现有入口（本仓库实际代码） | 通过判据 |"
    md << "| --- | --- | --- | --- |"
    md << "| L0 外层元信息 | 人工格式名、文件名、PEM/容器 banner | 工单字段；`PRIVATE_KEY_PATTERN` 仅做路由（`lib/sshkey.rb:64`） | 只能作为待核线索 |"
    md << "| L1 格式令牌识别 | 材料中真实的 SSH 类型（如 `ssh-ed25519`）或容器族 | `SSHKey.parse_ssh_public_key` 在空格分段中定位 `SSH_TYPES` 键（`lib/sshkey.rb:323`）；`OpenSSHPrivateKey.openssh_private_key?` 看 BEGIN 标记（`lib/sshkey/openssh_private_key.rb:37`） | 找到受支持类型令牌 / 容器标记 |"
    md << "| L2 严格结构解析 | 完整、自洽的线格式字段或可重建的密钥对象 | `unpacked_byte_array` 做严格 base64 往返与 RFC4251 分段（`lib/sshkey.rb:247`）；容器 `decode` 校验 magic、checkint 并重建密钥（`lib/sshkey/openssh_private_key.rb:42`）；PEM 走 `OpenSSL::PKey.read`（`lib/sshkey.rb:542`） | 全部段长度闭合 / 密钥对象成功加载 |"
    md << "| L3 可核对公钥身份 | 规范化 SSH wire blob 与指纹 | `SSHKey#public_key_blob` 规范化重编码（`lib/sshkey.rb:564`）；`sha256_fingerprint`（`lib/sshkey.rb:81`）；并用 `ssh-keygen -lf/-y`、`openssl pkey` 独立复核真正导出的公钥 | 库内两入口指纹一致且外部工具一致 |"
    md << "| L4 与已有登记比对 | 登记记录命中/不命中 | 以 L3 的规范 `SHA256` 指纹（或 blob 摘要）匹配 `06_existing_registry.json` | 指纹精确匹配登记记录；注释、格式名字段不参与 |"
    md << ""
    md << "关键边界：**L1 成功只说明“认出了格式线索”；L2+L3 成功才说明“拿到了可以核对的公钥身份”；L3 完成后才进入 L4 登记比对。**"
    md << ""
    md << "## 三、逐标本实测结果"
    md << ""
    md << "| 编号 | 材料 / 证据文件 | 入口 | SSHKey 实际识别 | 到达阶段 | 指纹或报错 | 外部复核 | 登记比对 | 裁定 |"
    md << "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"
    @specimens.each { |row| md << specimen_table_row(row) }
    md << ""
    md << "注：入口 A = 类级公开文本解析；入口 B = `SSHKey.new` 容器加载。S4 的 OpenSSH 私钥容器是 `ssh-keygen` 默认产物，" \
          "仅在本机临时目录用于走通入口 B 的容器分支与 `ssh-keygen -y` 交叉验证，不复制进工单证据包。"
    md << ""
    md << "## 四、两种正常表示归并为同一身份的证据"
    md << ""
    md << "本次临时主钥的规范身份，在库内两条解析入口的四种表示与系统工具复核路径上完全一致："
    md << ""
    md << "| 路径 | 实际调用 | 识别类型 | SHA256 指纹 |"
    md << "| --- | --- | --- | --- |"
    md << "| 入口 A · 原始注释公开行 S1 | `SSHKey.sha256_fingerprint(01…pub)` | `#{s1_type(s1)}` | `#{fp(s1)}` |"
    md << "| 入口 A · 换注释公开行 S2 | `SSHKey.sha256_fingerprint(02…pub)` | `#{s1_type(s2)}` | `#{fp(s2)}` |"
    md << "| 入口 B · PEM 公钥容器 S3 | `SSHKey.new(03…pem).sha256_fingerprint` | `#{s1_type(s3)}` | `#{fp(s3)}` |"
    md << "| 入口 B · OpenSSH 容器 S4 | `SSHKey.new(临时容器).sha256_fingerprint` | `#{s1_type(s4)}` | `#{fp(s4)}` |"
    md << "| 系统工具 · 公开行 | `ssh-keygen -lf 01…pub` | ED25519 | `#{@specimens.find { |s| s[:id] == "S1" }[:external][:ssh_keygen_fingerprint]}` |"
    md << "| 系统工具 · 从容器导出 | `ssh-keygen -y -f 临时容器` | `ssh-ed25519` | 导出 blob 与库内 blob 逐字节相同 |"
    md << "| 系统工具 · PEM | `openssl pkey -pubin -in 03…pem -text` | ED25519 Public-Key | PEM DER 末 32 字节 == SSH blob 末 32 字节 |"
    md << ""
    md << "规范 wire blob（base64）：`#{s4[:sshkey_trace][:exported][:blob_base64]}`"
    md << "blob 的 SHA256：`#{s4[:sshkey_trace][:exported][:blob_sha256]}`"
    md << ""
    md << "`ssh-keygen -lf` 原始输出："
    md << ""
    md << "```text"
    md << command_stdout("ssh-keygen -lf 01")
    md << command_stdout("ssh-keygen -lf 02")
    md << "```"
    md << ""
    md << "`ssh-keygen -y` 从临时容器导出的公开行与 S1 材料逐字符一致（仅注释本就相同），证明入口 B 读到的容器与入口 A 的公开材料是同一把钥。"
    md << ""
    md << "## 五、注释替换实验"
    md << ""
    md << "- 原行注释：`#{PRIMARY_COMMENT_ORIGINAL}`"
    md << "- 更换后注释：`#{PRIMARY_COMMENT_SWAPPED}`"
    md << "- 两份行的类型段与 base64 段完全相同：`#{s2[:sshkey_trace][:stages].any? { |st| st[:stage] == "L1_type_token" } ? "是（parse_ssh_public_key 只取 [类型, base64] 两段）" : "否"}`"
    md << "- 指纹：原行 `#{fp(s1)}`；换注释行 `#{fp(s2)}`；`ssh-keygen -lf` 对换注释行输出 `#{s2[:external][:ssh_keygen_fingerprint]}`"
    md << "- 登记匹配：两份材料都命中 `REG-2026-57215-001`。结论：**备注/注释变化属于同一公钥身份的重提交，不是新钥，也不应创建第二条批准记录。**"
    md << ""
    md << "## 六、截短对照：哪种状态只能看见容器中的线索"
    md << ""
    md << "### 6.1 截短 OpenSSH 容器副本（S6，核心对照）"
    md << ""
    md << "构造方式：取 `ssh-keygen` 生成的完整 OpenSSH 容器文本（#{c6[:full_container_text_bytes]} 字节），" \
          "只保留 `-----BEGIN OPENSSH PRIVATE KEY-----` 行与前两行 base64（残片文本 #{c6[:fragment_text_bytes]} 字节，" \
          "解码前缀 #{c6[:decoded_prefix_bytes]} 字节），丢弃 `-----END OPENSSH PRIVATE KEY-----` 与后续内容，模拟工单中未完整复制的材料。"
    md << ""
    md << "残片中仍能识别的容器线索（诊断脚本用只读读取器提取，**仅为线索，不是 SSHKey 判定**）："
    md << ""
    md << "| 线索 | 值 |"
    md << "| --- | --- |"
    md << "| PEM banner | `#{c6[:banner_present]}`（`-----BEGIN OPENSSH PRIVATE KEY-----`） |"
    md << "| 结束标记 | `#{c6[:end_label_present]}`（缺失） |"
    md << "| 容器 magic | `#{c6[:magic]}`，magic_ok=#{c6[:magic_ok]} |"
    md << "| ciphername / kdfname | `#{c6[:ciphername]}` / `#{c6[:kdfname]}`（均为 none） |"
    md << "| 密钥数量 | #{c6[:number_of_keys]} |"
    md << "| 内嵌公钥 blob 长度 | #{c6[:public_blob_length]} |"
    md << "| 内嵌类型令牌 | `#{c6[:embedded_type_token]}` |"
    if c6[:embedded_public_key_complete]
      md << "| 内嵌候选公钥（ carving ） | `#{c6[:embedded_public_key_hex]}`（残片前缀恰好包含完整 32 字节；与临时钥一致，但属离线 carving 线索） |"
    end
    md << ""
    md << "现有解析入口的真实结果："
    md << ""
    md << "```text"
    md << "SSHKey.new(残片) / SSHKey.sha256_fingerprint(残片) -> #{s6[:sshkey_trace][:stages].first&.dig(:error_class)}: #{s6[:sshkey_trace][:stages].first&.dig(:message)}"
    md << "ssh-keygen -y -f 残片 -> exit=#{s6[:external][:failure][:exitstatus]} stderr: #{s6[:external][:failure][:stderr]}"
    md << "```"
    md << ""
    md << "**裁定：这就是“只能看见容器中的线索、还不足以确认身份”的状态。** banner 与 magic 只能说明“这看起来是一个 OpenSSH 私钥容器”，" \
          "残片缺少 END 标记与完整私有段，`OpenSSHPrivateKey.decode` 在结构闭合检查前即失败；SSHKey 没有返回密钥对象、没有导出公钥、没有指纹；" \
          "`ssh-keygen` 同样拒绝。即使残片前缀里能 carving 出与测试钥相同的公钥字节，那也只是**未经完整解析与独立验证的线索**：" \
          "工单无法证明复制完整、字节未损坏、且该候选与登记库的对应关系可信。正确处置是退回提交方索取完整材料，而不是按头部格式名或 carving 结果登记。"
    md << ""
    md << "### 6.2 截短 OpenSSH 公开行（S5）"
    md << ""
    md << "材料仅保留 `#{c5[:clues][:type_token]} ` 类型段与 base64 前 32 字符（`#{File.read(File.join(@out_dir, "public-evidence", "04_truncated_openssh_line.pub")).strip}`）。"
    md << ""
    md << "- L1 `parse_ssh_public_key`：成功定位类型令牌 `#{c5[:clues][:type_token]}`（格式信息仍可识别）。"
    l2_error = c5[:stages].find { |st| st[:stage] == "L2_wire_structure" }
    md << "- L2 `unpacked_byte_array`：`#{l2_error&.dig(:error_class)}: #{l2_error&.dig(:message)}`。"
    s5_ext_fail = s5[:external][:failure]
    md << "- `SSHKey.valid_ssh_public_key?` = `#{c5[:strict_valid]}`；`ssh-keygen -lf` 拒绝（exit=#{s5_ext_fail&.dig(:exitstatus)}，stderr：`#{s5_ext_fail&.dig(:stderr)}`）。"
    md << "- 未加严格门槛的 `SSHKey.sha256_fingerprint` 输出 `#{c5[:ungated_sha256]}`，与真实身份 `#{primary_fp}` 不同——证明指纹形态字符串不能作为身份依据。"
    md << ""
    md << "### 6.3 截短 PEM 公钥（S7）"
    md << ""
    md << "材料保留 `-----BEGIN PUBLIC KEY-----` banner 与 24 字符 base64 前缀、无 END 标记；`SSHKey.new` 报 " \
          "`#{s7[:sshkey_trace][:stages].first&.dig(:error_class)}: #{s7[:sshkey_trace][:stages].first&.dig(:message)}`，" \
          "`ssh-keygen -lf` 同样拒绝。可见线索仅为 PEM 容器族标记，无法确认算法与公钥。"
    md << ""
    md << "## 七、与已有登记比对"
    md << ""
    md << "模拟登记库 `public-evidence/06_existing_registry.json`（只含公开字段）："
    md << ""
    md << "| 登记号 | 类型 | SHA256 指纹 | 备注 |"
    md << "| --- | --- | --- | --- |"
    @registry["records"].each do |rec|
      md << "| `#{rec["registration_id"]}` | `#{rec["ssh_type"]}` | `#{rec["sha256_fingerprint"]}` | `#{rec["registered_comment"]}` |"
    end
    md << ""
    md << "比对结果：S1–S4 四种正常表示全部精确命中 `REG-2026-57215-001`（即使 S2 注释已换、S3 换成 PEM 容器）；" \
          "阴性对照 S8 是另一把临时钥，命中 `REG-2026-OTHER-002` 且与主登记互不可匹配，证明比对不是“总是命中”。" \
          "S5–S7 无经确认的指纹，比对器返回“身份不足”，不产生任何登记结论。"
    md << ""
    md << "登记流程的操作含义：**只有走到 L3（严格解析 + 真正导出公钥的独立复核）之后，才允许用指纹查登记库**；" \
          "命中已有记录时按重提交/备注变更处理（本任务中即注释更换），不新建批准记录；未命中且身份已确认时才是新钥登记；" \
          "停在 L0/L1 的材料退回补全，工单可附本报告与公开证据包作为复核材料。"
    md << ""
    md << "## 八、工单附件与证据边界"
    md << ""
    md << "`diagnostics/out/public-evidence/` 内全部为公开信息（公钥行、SPKI PEM 公钥、截短的公开材料、登记库与工单元数据、工具复核日志）。" \
          "脚本最后扫描证据包，确认不存在任何 `-----BEGIN ... PRIVATE KEY-----` 标记（自检项“公开证据包不含任何私钥 PEM 标记”）。" \
          "临时私钥与截短容器残片只写在 `$TMPDIR/sshkey-registration-diag-*`，默认运行结束删除；加 `--keep-tmp` 可保留供本机复查，但该目录含私钥，不得随工单上传。"
    md << ""
    md << "证据包文件："
    md << ""
    @env[:evidence_files]&.each { |name| md << "- `public-evidence/#{name}`" }
    md << ""
    md << "完整结构化结果见 `diagnostics/out/evidence.json`（含每个阶段的真实异常类与消息、全部命令输出与自检结果）。"
    md << ""
    md << "## 九、本机复现"
    md << ""
    md << "```sh"
    md << "# 方式一：仓库提供的 Ruby 3.3 环境（首次先安装依赖）"
    md << "sh .feedback/ruby-env.sh install"
    md << "sh diagnostics/run.sh"
    md << ""
    md << "# 方式二：直接用系统 Ruby（仅依赖仓库 lib/ 与标准库）"
    md << "ruby diagnostics/ssh_registration_diagnosis.rb"
    md << ""
    md << "# 诊断真实工单收到的单份公开材料（只读取、不生成密钥）"
    md << "ruby diagnostics/ssh_registration_diagnosis.rb --probe /path/to/key.pub --label \"工单上的格式名\""
    md << "```"
    md << ""
    md << "## 十、自检结果（当次运行）"
    md << ""
    md << "| 检查 | 结果 | 细节 |"
    md << "| --- | --- | --- |"
    @checks.each { |c| md << "| #{c[:name]} | #{c[:ok] ? "PASS" : "FAIL"} | #{c[:detail]} |" }
    md << ""
    md << "---"
    md << "*本报告由 `diagnostics/ssh_registration_diagnosis.rb` 依据当次真实解析结果与外部工具输出生成；所有指纹、异常消息均为实际运行值。*"
    md.join("\n")
  end

  def specimen_table_row(row)
    trace = row[:sshkey_trace]
    type = trace[:identity] && trace[:identity][:ssh_type]
    type ||= trace[:clues][:type_token] || (trace[:clues][:banners] || []).join(",") || "-"
    fp = trace[:identity] && trace[:identity][:sha256]
    stage = trace[:confirmed] ? "L2/L3 通过" : (trace[:stages].map { |st| st[:stage] }.join("→") || "无")
    error = trace[:stages].find { |st| st[:status] == "error" }
    result_cell = if fp
                    "`#{fp}`"
                  elsif error
                    "#{error[:error_class]}: #{error[:message]}"
                  else
                    "-"
                  end
    ext = row[:external][:ssh_keygen_fingerprint]
    ext_cell = if ext
                 "`#{ext}`"
               elsif row[:external][:failure]
                 "拒绝(exit=#{row[:external][:failure][:exitstatus]})"
               elsif row[:external][:note]
                 row[:external][:note]
               else
                 "-"
               end
    reg = row[:registry_match] && row[:registry_match][:registration_id] || "不可比对"
    verdict = row[:state] == "identity_confirmed" ? "身份确认" : "仅线索/未确认"
    "| #{row[:id]} | #{row[:title]}<br>`#{row[:material_file]}` | #{row[:entry]} | `#{type}` | #{stage} | #{result_cell} | #{ext_cell} | #{reg} | **#{verdict}** |"
  end

  def s1_type(row)
    row[:sshkey_trace][:identity] && row[:sshkey_trace][:identity][:ssh_type]
  end

  def fp(row)
    row[:sshkey_trace][:identity] && row[:sshkey_trace][:identity][:sha256]
  end

  def command_stdout(prefix)
    entry = @r[:command_log].find { |c| c[:label].start_with?(prefix) }
    entry ? entry[:stdout] : "(未记录)"
  end
end

# 报告渲染需要证据文件清单（由 run_demo 写入 environment[:evidence_files]）

def main
  args = ARGV.dup
  probe_path = nil
  label = nil
  json_only = false
  keep_tmp = ENV["KEEP_TMP"] == "1"
  out_dir = File.join(REPO_ROOT, "diagnostics", "out")

  while (arg = args.shift)
    case arg
    when "--probe" then probe_path = args.shift
    when "--label" then label = args.shift
    when "--out" then out_dir = args.shift
    when "--keep-tmp" then keep_tmp = true
    when "--json" then json_only = true
    when "-h", "--help"
      puts File.read(__FILE__).split("\n").grep(/^#/).map { |line| line.sub(/^# ?/, "") }.join("\n")
      return 0
    else
      warn "未知参数: #{arg}"
      return 2
    end
  end

  FileUtils.mkdir_p(out_dir)
  engine = RegistrationDiagnostic.new(out_dir: out_dir, keep_tmp: keep_tmp)
  if probe_path
    exit engine.run_probe(probe_path, label, json_only)
  else
    code = engine.run_demo
    exit(code || 0)
  end
end

main if __FILE__ == $PROGRAM_NAME
