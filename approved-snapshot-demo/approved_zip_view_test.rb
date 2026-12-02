# frozen_string_literal: true

# Automated checks for the approved-snapshot mechanism.
#
# Run with the task environment (rubyzip + minitest from .feedback):
#   sh .feedback/ruby-env.sh ruby approved-snapshot-demo/approved_zip_view_test.rb
# or with any Ruby that can load the repo rubyzip:
#   ruby approved-snapshot-demo/approved_zip_view_test.rb

require 'minitest/autorun'
require 'fileutils'
require 'tmpdir'
require 'json'

require_relative 'approved_zip_view'

class ApprovedZipViewTest < Minitest::Test
  include ApprovedZipView

  def setup
    @tmp = Dir.mktmpdir('azv-test-')
    @zip = File.join(@tmp, 'archive.zip')
    @store_dir = File.join(@tmp, 'store')
    ApprovedZipView.create_fixture_archive(@zip)
    @manifest_v1 = ApprovedZipView.build_manifest(@zip)
    @store = ApprovedZipView::ApprovalStore.new(@store_dir)
    @approval_v1 = @store.approve!(@manifest_v1, approver: 'tester')
    @apv1 = @approval_v1['approval_id']
  end

  def teardown
    FileUtils.remove_entry(@tmp)
  end

  def gate(approval_id, zip_path, path, case_id = 't')
    ApprovedZipView::Gate.open_member(
      @store, approval_id, zip_path, path, case_id: case_id
    )
  end

  def test_manifest_synthesizes_parent_directories_from_descendants
    assert_equal 5, @manifest_v1['file_count']
    assert_equal %w[assets docs docs/notes], @manifest_v1['directories'].map { |d| d['path'] }
    @manifest_v1['directories'].each do |dir|
      assert dir['synthesized_from_descendants'], "#{dir['path']} must be synthesized"
      refute dir['explicit_zip_directory_entry']
    end
    docs = @manifest_v1['directories'].find { |d| d['path'] == 'docs' }
    assert_includes docs['descendant_files'], 'docs/guide.txt'
    assert_includes docs['descendant_files'], 'docs/notes/todo.txt'
  end

  def test_view_digest_is_stable_for_same_view_and_ignores_container_name
    again = ApprovedZipView.build_manifest(@zip)
    assert_equal @manifest_v1['view_digest'], again['view_digest']

    copy = File.join(@tmp, 'renamed-container.zip')
    FileUtils.cp(@zip, copy)
    via_copy = ApprovedZipView.build_manifest(copy)
    assert_equal @manifest_v1['view_digest'], via_copy['view_digest']
  end

  def test_approval_record_is_bound_to_view_digest_and_registry_is_append_only
    assert_equal @manifest_v1['view_digest'], @approval_v1['policy']['bound_view_digest']
    assert File.file?(@store.approval_file(@apv1))
    assert File.file?(@store.manifest_file(@manifest_v1['view_digest']))
    lines = File.readlines(@store.jsonl_path, chomp: true)
    assert_equal 1, lines.length
    assert_equal @apv1, JSON.parse(lines.first)['approval_id']
  end

  def test_approved_member_opens_before_update
    result = gate(@apv1, @zip, 'docs/guide.txt')
    assert result['allowed']
    assert_equal 'APPROVED_VIEW_VERSION_MATCH', result['reason_code']
    approved = @manifest_v1['files'].find { |f| f['path'] == 'docs/guide.txt' }
    assert_equal approved['sha256'], result['opened']['sha256']
    assert_equal approved['sha256'], result['checks']['current_sha256']
  end

  def test_rename_update_blocks_stale_approval_on_both_old_and_new_paths
    ApprovedZipView.rename_member(@zip, 'docs/guide.txt', 'docs/guide-renamed.txt')
    v2 = ApprovedZipView.build_manifest(@zip)
    refute_equal @manifest_v1['view_digest'], v2['view_digest']

    old_path = gate(@apv1, @zip, 'docs/guide.txt', 'old')
    refute old_path['allowed']
    assert_equal 'STALE_APPROVAL_MEMBER_RENAMED_OR_REMOVED', old_path['reason_code']
    refute old_path['checks']['path_in_current_enumeration']
    assert old_path['checks']['path_in_frozen_manifest']

    new_path = gate(@apv1, @zip, 'docs/guide-renamed.txt', 'new')
    refute new_path['allowed']
    assert_equal 'STALE_APPROVAL_PATH_NOT_IN_APPROVED_VIEW', new_path['reason_code']
    refute new_path['checks']['path_in_frozen_manifest']
  end

  def test_new_approval_for_renamed_view_opens_renamed_member
    ApprovedZipView.rename_member(@zip, 'docs/guide.txt', 'docs/guide-renamed.txt')
    v2 = ApprovedZipView.build_manifest(@zip)
    approval_v2 = @store.approve!(v2, approver: 'tester')
    result = gate(approval_v2['approval_id'], @zip, 'docs/guide-renamed.txt')
    assert result['allowed']
    assert_equal 'APPROVED_VIEW_VERSION_MATCH', result['reason_code']
    renamed = v2['files'].find { |f| f['path'] == 'docs/guide-renamed.txt' }
    assert_equal renamed['sha256'], result['opened']['sha256']
  end

  def test_stale_approval_denies_replaced_content_at_same_path
    # Update process that replaces the bytes of an unchanged member path.
    replacement = File.join(@tmp, 'replaced.zip')
    Zip::OutputStream.open(replacement) do |zos|
      zos.put_next_entry('docs/guide.txt')
      zos.write("CONTENT REPLACED AFTER APPROVAL\n")
      zos.put_next_entry('README.md')
      zos.write("readme v2\n")
    end
    result = gate(@apv1, replacement, 'docs/guide.txt')
    refute result['allowed']
    assert_equal 'STALE_APPROVAL_MEMBER_CONTENT_REPLACED', result['reason_code']
    assert result['checks']['path_in_frozen_manifest']
    assert result['checks']['path_in_current_enumeration']
    refute result['checks']['read_time_fingerprint_match']
  end

  def test_old_approval_still_reads_the_preserved_approved_version
    preserved = File.join(@tmp, 'archive-v1.zip')
    FileUtils.cp(@zip, preserved)
    ApprovedZipView.rename_member(@zip, 'docs/guide.txt', 'docs/guide-renamed.txt')

    result = gate(@apv1, preserved, 'docs/guide.txt')
    assert result['allowed'], result['reason_zh']
    assert_equal 'APPROVED_VIEW_VERSION_MATCH', result['reason_code']
  end

  def test_unknown_approval_is_denied
    result = gate('apv-does-not-exist', @zip, 'README.md')
    refute result['allowed']
    assert_equal 'UNKNOWN_APPROVAL', result['reason_code']
  end

  def test_path_normalization_rejects_traversal
    assert_raises(ArgumentError) { ApprovedZipView.normalize_path('../etc/passwd') }
    assert_raises(ArgumentError) { ApprovedZipView.normalize_path('docs//guide.txt') }
    assert_equal 'docs/guide.txt', ApprovedZipView.normalize_path('./docs/guide.txt/')
  end

  def test_query_returns_both_approvals_after_two_views
    ApprovedZipView.rename_member(@zip, 'docs/guide.txt', 'docs/guide-renamed.txt')
    v2 = ApprovedZipView.build_manifest(@zip)
    @store.approve!(v2, approver: 'tester')
    summary = @store.query_summary
    assert_equal 2, summary['approval_count']
    assert_equal 2, summary['manifests'].length
    refute_nil @store.find_approval(@apv1)
    refute_nil @store.find_manifest(@manifest_v1['view_digest'])
  end
end
