require_relative "test_helper"
require_relative "../lib/sshkey/rotation"
require "open3"
require "rbconfig"

class RotationRegistryTest < Test::Unit::TestCase
  include Fixtures

  def setup
    @clock = SSHKey::Rotation::FixedClock.new(Time.utc(2026, 12, 4, 9, 0, 0))
    @tool = SSHKey::Rotation::ApprovalTool.new(clock: @clock, parallel_window_seconds: 3600)
    @principal = "svc-deploy@test"
    @old_key = SSHKey.generate(type: "ed25519", comment: "old@test")
    @new_key = SSHKey.generate(type: "ed25519", comment: "new@test")
    @old_id = "SHA256:#{@old_key.sha256_fingerprint}"
    @new_id = "SHA256:#{@new_key.sha256_fingerprint}"
  end

  def test_material_identity_matches_known_sha256_vectors_and_all_formats
    line = SSHKey::Rotation::Material.parse("ssh-rsa #{SSH_PUBLIC_KEY1} me@example.com")
    assert_equal "SHA256:#{KEY1_SHA256_FINGERPRINT}", line.key_id
    assert_equal "ssh-rsa", line.ssh_type
    assert_equal 2048, line.bits
    assert_equal "me@example.com", line.comment

    ssh2 = SSHKey::Rotation::Material.parse(SSH2_PUBLIC_KEY1, source: "fixture-ssh2")
    assert_equal line.key_id, ssh2.key_id
    assert_equal line.canonical_public_key, ssh2.canonical_public_key
    assert_equal "me@example.com", ssh2.comment

    from_private = SSHKey::Rotation::Material.parse(SSH_PRIVATE_KEY1, source: "fixture-private")
    assert_equal line.key_id, from_private.key_id
    assert_equal :private_key, from_private.format

    ecdsa = SSHKey::Rotation::Material.parse("ecdsa-sha2-nistp256 #{SSH_PUBLIC_KEY_ECDSA_256}")
    assert_equal "SHA256:#{ECDSA_256_SHA256_FINGERPRINT}", ecdsa.key_id
    assert_equal 256, ecdsa.bits
  end

  def test_same_blob_with_different_comments_and_formats_shares_identity
    blob = @old_key.ssh_public_key.split[1]
    as_line = SSHKey::Rotation::Material.parse("#{@old_key.typestr} #{blob} comment-one")
    as_ssh2 = SSHKey::Rotation::Material.parse(
      SSHKey.ssh_public_key_to_ssh2_public_key(@old_key.ssh_public_key, "Comment" => "comment-two")
    )

    assert_equal as_line.key_id, as_ssh2.key_id
    assert_equal as_line.canonical_public_key, as_ssh2.canonical_public_key
    assert_not_equal as_line.comment, as_ssh2.comment
    assert_equal @old_id, as_line.key_id
  end

  def test_invalid_materials_fail_with_structured_parse_errors
    assert_raise(SSHKey::Rotation::MaterialParseError) { SSHKey::Rotation::Material.parse("") }
    assert_raise(SSHKey::Rotation::MaterialParseError) { SSHKey::Rotation::Material.parse("   ") }
    assert_raise(SSHKey::Rotation::MaterialParseError) do
      SSHKey::Rotation::Material.parse("just some registration text without a key")
    end

    error = assert_raise(SSHKey::Rotation::MaterialParseError) do
      SSHKey::Rotation::Material.parse("ssh-ed25519 AAAA-not-valid-base64!!! corrupted")
    end
    assert_equal :openssh_line, error.format
    assert_not_nil error.reason

    assert_raise(SSHKey::Rotation::MaterialParseError) do
      SSHKey::Rotation::Material.parse(
        "---- BEGIN SSH2 PUBLIC KEY ----\nComment: truncated\nAAAAC3NzaC1lZDI1NTE5AAAAIshort\n---- END SSH2 PUBLIC KEY ----"
      )
    end

    # A parse failure is captured on the submission instead of escaping.
    submission = @tool.submit(@principal, "ssh-ed25519 AAAA-bad!!!")
    assert_equal :parse_failed, submission.status
    assert_kind_of SSHKey::Rotation::MaterialParseError, submission.error
    assert_nil submission.material
  end

  def test_first_approval_assigns_generation_one_and_accepts_key
    submission = @tool.submit(@principal, @old_key.ssh_public_key, source: "first")
    record = @tool.approve(submission)

    assert_equal 1, record.generation
    assert_equal @old_id, record.key_id
    assert_equal [1], @tool.generations(@principal)
    assert_equal 1, @tool.current_generation(@principal)
    assert_equal [@old_id], @tool.accepted_key_ids(@principal)
    assert_includes @tool.events.map(&:type), "first_key_approved"
  end

  def test_same_key_via_second_material_creates_no_record_copy
    @tool.approve(@tool.submit(@principal, @old_key.ssh_public_key, source: "line-a"))
    @clock.advance(300)

    ssh2_material = SSHKey.ssh_public_key_to_ssh2_public_key(
      @old_key.ssh_public_key, "Comment" => "alt-rfc4716"
    )
    second = @tool.submit(@principal, ssh2_material, source: "ssh2-b")
    assert_equal :material_resubmission, second.classification
    @tool.approve(second)

    snapshot = @tool.snapshot[:principals][@principal]
    assert_equal 1, snapshot[:records].size
    assert_equal [1], snapshot[:generations]

    record = @tool.record_for(@principal, @old_id)
    assert_equal %w[openssh_line rfc4716_public], record.source_formats
    assert_includes @tool.events.map(&:type), "resubmission_linked"
  end

  def test_comment_only_resubmission_updates_note_without_generation_bump
    @tool.approve(@tool.submit(@principal, @old_key.ssh_public_key, source: "a"))
    @clock.advance(10)

    blob = @old_key.ssh_public_key.split[1]
    renamed = @tool.submit(
      @principal, "#{@old_key.typestr} #{blob} deploy-bot@prod", source: "note-c"
    )
    assert_equal :note_update, renamed.classification
    @tool.approve(renamed)

    record = @tool.record_for(@principal, @old_id)
    assert_equal "deploy-bot@prod", record.note
    assert_equal 1, record.generation
    assert_equal 1, @tool.snapshot[:principals][@principal][:records].size
    assert_includes @tool.events.map(&:type), "note_updated"

    @tool.update_note(@principal, @old_id, "manual-note")
    assert_equal "manual-note", @tool.record_for(@principal, @old_id).note
  end

  def test_exact_resubmission_is_idempotent
    material = @old_key.ssh_public_key
    @tool.approve(@tool.submit(@principal, material))

    duplicate = @tool.submit(@principal, material)
    assert_equal :duplicate_submission, duplicate.classification
    @tool.approve(duplicate)

    assert_equal 1, @tool.snapshot[:principals][@principal][:records].size
    assert_includes @tool.events.map(&:type), "duplicate_ignored"
  end

  def test_different_public_key_is_true_next_generation_with_parallel_window
    @tool.approve(@tool.submit(@principal, @old_key.ssh_public_key))
    @clock.advance(600) # 09:10

    rotation = @tool.approve(@tool.submit(@principal, @new_key.ssh_public_key))
    assert_equal 2, rotation.generation
    assert_equal @old_id, rotation.rotation_from_key_id
    assert_equal [1, 2], @tool.generations(@principal)
    assert_equal 2, @tool.current_generation(@principal)

    # Inside the one-hour parallel window both generations are readable.
    assert_equal [1, 2], @tool.accepted_records(@principal).map(&:generation)
    assert_equal [@old_id, @new_id], @tool.accepted_key_ids(@principal)
    assert_equal 2, @tool.readable_public_keys(@principal).size

    @clock.advance(1800) # 09:40, still before the 10:10 expiry
    assert_equal [1, 2], @tool.accepted_records(@principal).map(&:generation)

    @clock.advance(2000) # 10:13, after the half-open window expired
    assert_equal [2], @tool.accepted_records(@principal).map(&:generation)
    assert_equal [@new_id], @tool.accepted_key_ids(@principal)
  end

  def test_batch_partial_failure_is_isolated_from_approved_old_key
    @tool.approve(@tool.submit(@principal, @old_key.ssh_public_key, source: "old"))

    batch = @tool.import_batch(@principal, [
      { label: "corrupt", text: "ssh-ed25519 AAAA-not-valid!!! broken" },
      { label: "new-key", text: @new_key.ssh_public_key },
      { label: "old-private-export", text: @old_key.private_key }
    ], source_prefix: "test-batch")

    assert_equal({ total: 3, parsed: 2, parse_failed: 1 }, batch.counts)
    failed = batch.failed_items.first
    assert_equal "corrupt", failed.label
    assert_equal :parse_failed, failed.submission.status
    assert_kind_of SSHKey::Rotation::MaterialParseError, failed.submission.error

    # Nothing from the failed item or the unapproved new key mutated records.
    assert_equal [@old_id], @tool.accepted_key_ids(@principal)
    assert_equal 1, @tool.snapshot[:principals][@principal][:records].size
    assert_includes @tool.events.map(&:type), "material_parse_failed"

    # The private-key material exports the same old identity and links to gen1.
    @tool.approve(batch.items[2].submission)
    assert_equal %w[openssh_line private_key], @tool.record_for(@principal, @old_id).source_formats

    # The valid new candidate can still be approved afterwards.
    @tool.approve(batch.items[1].submission)
    assert_equal [1, 2], @tool.generations(@principal)
  end

  def test_approve_parse_failed_submission_raises
    submission = @tool.submit(@principal, "unparseable material")
    assert_raise(SSHKey::Rotation::ApprovalError) { @tool.approve(submission) }
  end

  def test_withdraw_replacement_restores_old_and_reapprove_reuses_generation
    @tool.approve(@tool.submit(@principal, @old_key.ssh_public_key)) # 09:00 gen1
    @clock.advance(600)
    @tool.approve(@tool.submit(@principal, @new_key.ssh_public_key)) # 09:10 gen2 window -> 10:10

    @clock.advance(900) # 09:25 inside first parallel window
    assert_equal [1, 2], @tool.accepted_records(@principal).map(&:generation)

    @tool.withdraw(@principal, generation: 2, reason: "temporary hold")
    @clock.advance(300) # 09:30
    assert_equal [1], @tool.accepted_records(@principal).map(&:generation)
    assert_equal :current, @tool.record_for(@principal, @old_id).state
    assert_equal :withdrawn, @tool.record_for(@principal, @new_id).state
    assert_equal 1, @tool.current_generation(@principal)

    # Correct re-approval via a different serialization of the same K2.
    new_ssh2 = SSHKey.ssh_public_key_to_ssh2_public_key(
      @new_key.ssh_public_key, "Comment" => "new via rfc4716 reapproval"
    )
    reapproval = @tool.submit(@principal, new_ssh2, source: "reapprove-ssh2")
    assert_equal :reactivation, reapproval.classification
    reactivated = @tool.approve(reapproval)

    snapshot = @tool.snapshot[:principals][@principal]
    assert_equal 2, snapshot[:records].size
    assert_equal [1, 2], snapshot[:generations]
    assert_equal 2, snapshot[:current_generation]
    assert_equal :current, reactivated.state
    assert_includes @tool.events.map(&:type), "rotation_withdrawn"
    assert_includes @tool.events.map(&:type), "rotation_reapproved"

    @clock.advance(1800) # 10:00 inside the fresh 09:30->10:30 window
    assert_equal [1, 2], @tool.accepted_records(@principal).map(&:generation)
    @clock.advance(1800) # 10:30 boundary (half-open)
    assert_equal [2], @tool.accepted_records(@principal).map(&:generation)
  end

  def test_withdraw_unknown_generation_raises
    assert_raise(SSHKey::Rotation::ApprovalError) do
      @tool.withdraw(@principal, generation: 99)
    end
  end

  def test_fixed_clock_advances_deterministically
    clock = SSHKey::Rotation::FixedClock.new(Time.utc(2026, 1, 1, 0, 0, 0))
    assert_equal "2026-01-01T00:00:00Z", clock.iso8601
    clock.advance(61)
    assert_equal "2026-01-01T00:01:01Z", clock.iso8601
    clock.seek(Time.utc(2026, 12, 4, 11, 5, 0))
    assert_equal "2026-12-04T11:05:00Z", clock.iso8601
  end

  def test_report_payload_and_markdown_contain_only_public_material
    @tool.approve(@tool.submit(@principal, @old_key.ssh_public_key))
    # Processing private material proves the report never serialises the secret.
    private_submission = @tool.submit(@principal, @old_key.private_key, source: "private-derive")
    @tool.approve(private_submission)

    snapshot = @tool.snapshot
    report = {
      title: "test report",
      question_id: "TEST",
      generated_at: "2026-12-04T12:00:00Z",
      scenario: { principal: @principal, fixed_clock_start: @clock.start.iso8601,
                 parallel_window_seconds: 3600 },
      identities: [],
      clock_checks: [],
      batch: nil,
      records: snapshot[:principals][@principal][:records],
      submissions: snapshot[:submissions],
      timeline: snapshot[:events],
      acceptance: { passed: true, checks: [] },
      privacy: {}
    }

    json = JSON.pretty_generate(report)
    markdown = SSHKey::Rotation::Report.to_markdown(report)

    assert_equal [], SSHKey::Rotation::Report.private_material_leaks?(json + markdown)
    assert_not_includes json, "BEGIN OPENSSH PRIVATE KEY"
    assert_not_includes markdown, "BEGIN OPENSSH PRIVATE KEY"
    assert_includes markdown, @old_id
    assert_includes markdown, @old_key.ssh_public_key.split[1][0, 20]
  end

  def test_demo_script_runs_end_to_end_and_writes_passing_report
    demo_path = File.expand_path("../demo/rotation_demo.rb", __dir__)
    stdout, stderr, status = Open3.capture3(RbConfig.ruby, demo_path)

    assert(status.success?, "demo failed:\nSTDOUT:\n#{stdout}\nSTDERR:\n#{stderr}")
    report_path = File.expand_path("../reports/rotation-demo-report.json", __dir__)
    assert File.file?(report_path), "demo did not write #{report_path}"

    report = JSON.parse(File.read(report_path))
    assert_equal true, report["acceptance"]["passed"]
    assert_equal 7, report["clock_checks"].size
    assert_equal [1, 2], report["records"].map { |record| record["generation"] }.sort
    assert_equal 1, report["batch"]["counts"]["parse_failed"]
    assert_equal [], SSHKey::Rotation::Report.private_material_leaks?(
      File.read(File.expand_path("../reports/rotation-demo-report.md", __dir__)) +
        File.read(report_path)
    )
  end
end
