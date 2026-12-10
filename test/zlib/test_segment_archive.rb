# frozen_string_literal: true

require "test/unit"
require "stringio"
require "tmpdir"
require "json"
require "open3"
require_relative "../../lib/zlib/segment_archive"

class TestZlibSegmentArchive < Test::Unit::TestCase
  SA = Zlib::SegmentArchive

  def setup
    @rng = Random.new(77767)
  end

  def zsegment(payload)
    Zlib::Deflate.deflate(payload.b)
  end

  def gsegment(payload)
    Zlib.gzip(payload.b)
  end

  def full_crc(payloads)
    Zlib.crc32(payloads.join)
  end

  def test_healthy_archive_digest_matches_real_full_scan
    payloads = ["alpha segment " * 40, "", "beta-" + @rng.bytes(1200), "", "gamma " * 200]
    segments = payloads.map { |payload| zsegment(payload) }

    summary = SA.verify(segments)

    assert_equal(summary.crc32, SA.verify_archive(segments).crc32)
    assert_true(summary.valid?)
    assert_equal(:verified, summary.state)
    assert_equal(payloads.size, summary.segment_count)
    assert_equal(payloads.join.bytesize, summary.length)
    assert_equal(full_crc(payloads), summary.crc32)
    assert_equal(format("%08x", full_crc(payloads)), summary.digest)
    assert_equal(
      payloads.map(&:bytesize),
      summary.results.map(&:length)
    )
    assert_equal(
      payloads.map { |payload| Zlib.crc32(payload) },
      summary.results.map(&:crc32)
    )
    assert_equal([false, true, false, true, false], summary.results.map(&:empty?))
    assert_equal([:zlib, :zlib, :zlib, :zlib, :zlib], summary.results.map(&:format))
  end

  def test_empty_segments_are_legal_and_keep_order
    payloads = ["head", "", "middle", "", "", "tail"]
    summary = SA.verify(payloads.map { |payload| zsegment(payload) })

    assert_true(summary.valid?)
    assert_equal(Zlib.crc32("headmiddletail"), summary.crc32)
    assert_equal(14, summary.length)
    empty_positions = summary.results.each_with_index.select { |result, _| result.empty? }.map(&:last)
    assert_equal([1, 3, 4], empty_positions)

    # The same archive without the empty segments must share the digest.
    compact = SA.verify(["head", "middle", "tail"].map { |payload| zsegment(payload) })
    assert_equal(compact.crc32, summary.crc32)
    assert_equal(compact.length, summary.length)

    # Empty segments still occupy their manifest position for later attribution.
    mixed = SA.verify([
      { data: zsegment("a") },
      { data: zsegment("") },
      { data: truncated_zlib },
      { data: zsegment("after") }
    ])
    failure = mixed.failures.first
    assert_equal(2, failure.position)
    assert_equal(:truncated, failure.reason)
    assert_true(mixed.results[3].complete?)
  end

  def test_empty_only_archive
    summary = SA.verify(3.times.map { zsegment("") })

    assert_true(summary.valid?)
    assert_equal(3, summary.segment_count)
    assert_equal(0, summary.length)
    assert_equal(0, summary.crc32)
    assert_equal("00000000", summary.digest)
    assert_equal(3, summary.results.count(&:empty?))
  end

  def test_declared_length_mismatch_is_incomplete_single_segment
    compressed = zsegment("x" * 100)

    result = SA.verify_segment({ data: compressed, length: 999 })

    assert_false(result.complete?)
    assert_true(result.failed?)
    assert_true(result.incomplete?)
    assert_equal(:length_mismatch, result.reason)
    assert_equal(100, result.length)
    assert_equal(999, result.declared_length)
    assert_equal(Zlib.crc32("x" * 100), result.crc32)

    error = assert_raise(SA::SegmentIncompleteError) do
      SA.verify_segment!({ data: compressed, length: 999 })
    end
    assert_equal(:length_mismatch, error.reason)
    assert_equal(100, error.actual_length)
    assert_equal(999, error.declared_length)
    assert_equal(Zlib.crc32("x" * 100), error.actual_crc32)
  end

  def test_declared_length_mismatch_fails_whole_archive_with_attribution
    bad = { data: zsegment("x" * 100), length: 999 }
    summary = SA.verify([
      { data: zsegment("ok-zero" * 5) },
      bad,
      { data: zsegment("ok-two" * 5) }
    ])

    assert_false(summary.valid?)
    assert_equal(:invalid, summary.state)
    assert_nil(summary.crc32)
    assert_nil(summary.digest)
    assert_equal(1, summary.failures.size)
    failure = summary.failures.first
    assert_equal(1, failure.position)
    assert_equal(:length_mismatch, failure.reason)
    assert_equal(999, failure.declared_length)
    assert_equal(100, failure.length)
    assert_true(summary.results[0].complete?)
    assert_true(summary.results[2].complete?)

    raised = assert_raise(SA::ArchiveInvalid) do
      SA.verify([bad], strict: true)
    end
    assert_equal(1, raised.summary.failures.size)
  end

  def test_truncated_zlib_tail_is_attributed_to_its_segment
    payload = "tail-data-" * 500
    good = zsegment(payload)
    truncated = good.byteslice(0, good.bytesize - 5)

    summary = SA.verify([
      zsegment("before"),
      truncated,
      zsegment("after")
    ], format: :auto)

    assert_false(summary.valid?)
    failure = summary.failures.first
    assert_equal(1, failure.position)
    assert_true(failure.truncated?)
    assert_equal("Zlib::BufError", failure.error_class)
    assert_true(summary.results[0].complete?)
    assert_true(summary.results[2].complete?)
    assert_equal(Zlib.crc32("before"), summary.results[0].crc32)
    assert_equal(Zlib.crc32("after"), summary.results[2].crc32)
  end

  def test_truncated_gzip_footer_is_attributed_to_its_segment
    payload = "gzip-tail-data-" * 200
    good = gsegment(payload)
    truncated = good.byteslice(0, good.bytesize - 4)

    summary = SA.verify([
      gsegment("before-gz"),
      truncated,
      gsegment("after-gz")
    ])

    assert_false(summary.valid?)
    failure = summary.failures.first
    assert_equal(1, failure.position)
    assert_true(failure.truncated?)
    assert_equal(:missing_footer, failure.reason)
    assert_equal("Zlib::GzipFile::NoFooter", failure.error_class)
    assert_true(summary.results[0].complete?)
    assert_true(summary.results[2].complete?)
  end

  def test_same_length_different_content_produces_different_digests
    first = "A" * 4096
    second = "B" * 4096
    head = zsegment("head")
    tail = zsegment("tail")

    summary_a = SA.verify([head, zsegment(first), tail])
    summary_b = SA.verify([head, zsegment(second), tail])

    assert_true(summary_a.valid?)
    assert_true(summary_b.valid?)
    assert_equal(first.bytesize, second.bytesize)
    assert_not_equal(summary_a.crc32, summary_b.crc32)
    assert_not_equal(summary_a.digest, summary_b.digest)
    assert_equal(
      Zlib.crc32("head" + first + "tail"),
      summary_a.crc32
    )
    assert_equal(
      Zlib.crc32("head" + second + "tail"),
      summary_b.crc32
    )
  end

  def test_declared_crc_detects_same_length_swap
    intended = "A" * 4096
    actual = "B" * 4096

    summary = SA.verify([
      { data: zsegment("head") },
      { data: zsegment(actual), length: actual.bytesize, crc32: Zlib.crc32(intended) },
      { data: zsegment("tail") }
    ])

    assert_false(summary.valid?)
    failure = summary.failures.first
    assert_equal(1, failure.position)
    assert_equal(:crc_mismatch, failure.reason)
    assert_equal(Zlib.crc32(intended), failure.declared_crc32)
    assert_equal(Zlib.crc32(actual), failure.crc32)
    assert_false(failure.incomplete?)
    assert_true(summary.results[0].complete?)
    assert_true(summary.results[2].complete?)
  end

  def test_segment_order_changes_unified_digest
    first = SA.verify([zsegment("aaa"), zsegment("bbb")])
    second = SA.verify([zsegment("bbb"), zsegment("aaa")])

    assert_true(first.valid?)
    assert_true(second.valid?)
    assert_not_equal(first.crc32, second.crc32)
    assert_equal(Zlib.crc32("aaabbb"), first.crc32)
    assert_equal(Zlib.crc32("bbbaaa"), second.crc32)
  end

  def test_mixed_zlib_gzip_and_empty_formats_auto_detected
    summary = SA.verify([
      zsegment("zlib-segment"),
      gsegment("gzip-segment"),
      zsegment(""),
      gsegment("")
    ])

    assert_true(summary.valid?)
    assert_equal(
      Zlib.crc32("zlib-segment" + "gzip-segment"),
      summary.crc32
    )
    assert_equal([:zlib, :gzip, :zlib, :gzip], summary.results.map(&:format))
    assert_equal([false, false, true, true], summary.results.map(&:empty?))
    assert_equal(4, summary.segment_count)
  end

  def test_explicit_raw_deflate_format
    raw = Zlib::Deflate.new(Zlib::DEFAULT_COMPRESSION, -Zlib::MAX_WBITS)
    compressed = raw.deflate("raw-deflate-payload", Zlib::FINISH)
    raw.close

    summary = SA.verify([{ data: compressed, format: :raw }])
    assert_true(summary.valid?)
    assert_equal(:raw, summary.results.first.format)
    assert_equal(Zlib.crc32("raw-deflate-payload"), summary.crc32)
  end

  def test_chunk_size_does_not_change_result
    first_payload = @rng.bytes(5000)
    second_payload = @rng.bytes(3000)
    expected = Zlib.crc32(first_payload + second_payload)

    [1, 7, 64, 4096, 65_536].each do |chunk_size|
      summary = SA.verify(
        [zsegment(first_payload), gsegment(second_payload)],
        chunk_size: chunk_size
      )
      assert_true(summary.valid?, "chunk_size=#{chunk_size} should verify")
      assert_equal(expected, summary.crc32, "chunk_size=#{chunk_size} digest")
      assert_equal(8000, summary.length, "chunk_size=#{chunk_size} length")
    end
  end

  def test_repeated_verification_is_deterministic_and_stateless
    segments = [zsegment(@rng.bytes(10_000)), gsegment(@rng.bytes(4000)), zsegment("")]
    first = SA.verify(segments)
    second = SA.verify(segments)
    assert_equal(first.to_h, second.to_h)
    assert_equal(first.digest, SA.verify(segments).digest)
  end

  def test_result_and_summary_are_json_serializable
    summary = SA.verify([zsegment("json"), zsegment("")])
    json = JSON.generate(summary.to_h)
    parsed = JSON.parse(json)
    assert_equal(true, parsed["valid"])
    assert_equal(format("%08x", Zlib.crc32("json")), parsed["digest"])
    assert_equal(2, parsed["results"].size)
    assert_equal(true, parsed["results"][1]["empty"])
  end

  def test_manifest_file_with_relative_paths_and_hex_crc
    Dir.mktmpdir("segment-manifest-") do |dir|
      File.binwrite(File.join(dir, "0.z"), zsegment("manifest-zero"))
      File.binwrite(File.join(dir, "1.z"), zsegment(""))
      File.binwrite(File.join(dir, "2.gz"), gsegment("manifest-two"))
      manifest = {
        "format" => "auto",
        "segments" => [
          { "id" => "s0", "file" => "0.z", "length" => "manifest-zero".bytesize,
            "crc32" => format("%08x", Zlib.crc32("manifest-zero")) },
          { "id" => "empty", "file" => "1.z", "length" => 0 },
          { "id" => "s2", "file" => "2.gz", "length" => "manifest-two".bytesize }
        ]
      }
      manifest_path = File.join(dir, "manifest.json")
      File.write(manifest_path, JSON.pretty_generate(manifest))

      summary = SA.verify_manifest(manifest_path)
      assert_true(summary.valid?, summary.failures.map(&:error_message).join("; "))
      assert_equal(
        Zlib.crc32("manifest-zero" + "" + "manifest-two"),
        summary.crc32
      )

      manifest["segments"][0]["length"] = 999
      File.write(manifest_path, JSON.pretty_generate(manifest))
      broken = SA.verify_manifest(manifest_path)
      assert_false(broken.valid?)
      assert_equal(:length_mismatch, broken.failures.first.reason)
    end
  end

  def test_unrecognized_header_is_attributed_as_format_error
    summary = SA.verify(["not a compressed segment at all"])
    failure = summary.failures.first
    assert_equal(0, failure.position)
    assert_equal(:format_error, failure.reason)
  end

  def test_cli_end_to_end
    Dir.mktmpdir("segment-cli-") do |dir|
      File.binwrite(File.join(dir, "good.z"), zsegment("cli-good"))
      File.binwrite(File.join(dir, "empty.z"), zsegment(""))
      good_manifest = File.join(dir, "good.json")
      File.write(good_manifest, JSON.generate({
        "segments" => [
          { "id" => "good", "file" => "good.z", "length" => "cli-good".bytesize },
          { "id" => "empty", "file" => "empty.z", "length" => 0 }
        ]
      }))

      ruby = cli_ruby
      cli = File.expand_path("../../bin/zlib-segment-verify", __dir__)

      out, err, status = Open3.capture3(ruby, cli, good_manifest, "--json")
      assert_true(status.success?, "CLI healthy failed: #{err}")
      parsed = JSON.parse(out)
      assert_equal(true, parsed["valid"])
      assert_equal(format("%08x", Zlib.crc32("cli-good")), parsed["digest"])
      assert_empty(err)

      bad_manifest = File.join(dir, "bad.json")
      File.write(bad_manifest, JSON.generate({
        "segments" => [{ "file" => "good.z", "length" => 1 }]
      }))
      out, err, status = Open3.capture3(ruby, cli, "verify", bad_manifest, "--json")
      assert_false(status.success?)
      assert_equal(2, status.exitstatus)
      parsed = JSON.parse(out)
      assert_equal(false, parsed["valid"])
      assert_nil(parsed["digest"])
      assert_equal(:length_mismatch, parsed["results"][0]["reason"].to_sym)
    end
  end

  def test_parse_crc32_accepts_common_declaration_forms
    assert_equal(0x0956_6200, SA.parse_crc32(0x0956_6200))
    assert_equal(0x0956_6200, SA.parse_crc32("0x09566200"))
    assert_equal(0x0956_6200, SA.parse_crc32("09566200")) # canonical 8-hex with leading zero
    assert_equal(0x947f_174f, SA.parse_crc32("947f174f"))
    assert_equal(907_060_870, SA.parse_crc32("907060870")) # plain decimal
    assert_nil(SA.parse_crc32(nil))
    assert_raise(ArgumentError) { SA.parse_crc32("not-a-crc") }
  end

  def test_empty_compressed_source_is_a_failed_segment_not_an_empty_business_segment
    result = SA.verify_segment("")
    assert_false(result.complete?)
    assert_equal(:format_error, result.reason)
    assert_equal(0, result.length)
  end

  def test_missing_file_path_is_attributed_without_raising
    summary = SA.verify([
      { data: zsegment("healthy") },
      { path: File.join(Dir.tmpdir, "definitely-missing-segment-#{Process.pid}.z") },
      { data: zsegment("also-healthy") }
    ])

    assert_false(summary.valid?)
    failure = summary.failures.first
    assert_equal(1, failure.position)
    assert_equal(:missing_segment, failure.reason)
    assert_true(summary.results[0].complete?)
    assert_true(summary.results[2].complete?)
  end

  def test_malformed_and_truncated_streams_never_crash_batch_verification
    healthy = zsegment(("fuzz-payload-" * 200))
    gz_healthy = gsegment(("gzip-fuzz-" * 200))
    malformed_inputs = [
      "".b,
      "not a compressed stream".b,
      "\x1f\x8b\x08\x00broken-gzip".b,
      "\x78\x9c" + "\x00\x00\x00\x00".b,
      healthy.byteslice(0, 1),
      healthy.byteslice(0, 7),
      healthy.byteslice(0, healthy.bytesize / 2),
      healthy.byteslice(0, healthy.bytesize - 1),
      healthy.byteslice(0, healthy.bytesize - 4),
      gz_healthy.byteslice(0, gz_healthy.bytesize - 1),
      gz_healthy.byteslice(0, gz_healthy.bytesize - 4),
      gz_healthy.byteslice(0, gz_healthy.bytesize / 2),
      @rng.bytes(healthy.bytesize)
    ]

    malformed_inputs.each_with_index do |bad, index|
      summary = SA.verify([zsegment("before-#{index}"), bad, zsegment("after-#{index}")])
      assert_false(summary.valid?, "malformed input ##{index} should invalidate")
      failure = summary.failures.first
      assert_equal(1, failure.position, "malformed input ##{index} attribution position")
      assert_not_nil(failure.reason, "malformed input ##{index} reason")
      assert_true(summary.results[0].complete?, "malformed input ##{index} left neighbor before healthy")
      assert_true(summary.results[2].complete?, "malformed input ##{index} left neighbor after healthy")
    end
  end

  private

  def truncated_zlib
    good = zsegment("will be cut in the middle of the stream" * 10)
    good.byteslice(0, good.bytesize - 7)
  end

  def cli_ruby
    venv_ruby = File.expand_path("../../.venv/bin/ruby", __dir__)
    return venv_ruby if File.executable?(venv_ruby)

    RbConfig.ruby
  end
end
