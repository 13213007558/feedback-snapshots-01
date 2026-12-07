require "common"

class AttributePolicyTest < Net::SFTP::TestCase
  include Net::SFTP::Constants::PacketTypes

  T0 = 1_700_000_000
  T1 = 1_700_000_060
  TIME_ATTRS = { :atime => T0, :mtime => T1 }.freeze
  MIXED_ATTRS = TIME_ATTRS.merge(:permissions => 0600, :owner => "ops").freeze

  def maintenance_policy
    @maintenance_policy ||= Net::SFTP::AttributePolicy.maintenance_window
  end

  # Builds a scripted SFTP session inside the Net::SSH test IO extension, as
  # the stock +sftp+ helper does lazily from within assert_scripted blocks.
  def scripted_policy_session(version, policy = maintenance_policy)
    Net::SFTP::Session.new(connection, version, attribute_policy: policy)
  end

  #-- rule engine -----------------------------------------------------------

  def test_maintenance_policy_allows_times_and_gates_owner_and_permissions
    policy = maintenance_policy

    assert_equal :allowed, policy.classify(:atime)
    assert_equal :allowed, policy.classify(:mtime)
    assert_equal :allowed, policy.classify(:mtime_nseconds)

    %i[uid gid owner group permissions].each do |field|
      assert_equal :approval_required, policy.classify(field), "#{field} must require approval"
    end

    # Fields outside the maintenance story default to the approval gate rather
    # than being silently allowed.
    assert_equal :approval_required, policy.classify(:mime_type)
    assert_equal "maintenance-window", policy.name
  end

  def test_custom_policy_buckets_default_and_overlap_validation
    policy = Net::SFTP::AttributePolicy.new(
      :name => "custom",
      :allow => %i[mtime],
      :require_approval => %i[permissions],
      :deny => %i[acl],
      :default => :deny
    )

    assert_equal :allowed, policy.classify(:mtime)
    assert_equal :approval_required, policy.classify(:permissions)
    assert_equal :denied, policy.classify(:acl)
    assert_equal :denied, policy.classify(:mime_type)

    assert_equal :allowed, Net::SFTP::AttributePolicy.new(default: :allow).classify(:anything)
    assert_equal :denied, Net::SFTP::AttributePolicy.new(default: :denied).classify(:anything)

    assert_raises(ArgumentError) do
      Net::SFTP::AttributePolicy.new(allow: %i[x], deny: %i[x])
    end
  end

  def test_decider_block_can_drive_decisions
    policy = Net::SFTP::AttributePolicy.new do |field|
      field == :mtime ? :allowed : :denied
    end

    assert_equal :allowed, policy.classify(:mtime)
    assert_equal :denied, policy.classify(:permissions)
  end

  def test_approval_covers_only_listed_fields_and_coerces_hashes
    approval = Net::SFTP::AttributeApproval.new(
      :reference => "CHG-20261208-01",
      :fields => %w[permissions owner],
      :granted_by => "change-board"
    )

    assert approval.covers?(:permissions)
    assert approval.covers?("owner")
    refute approval.covers?(:uid)
    assert_equal "CHG-20261208-01", approval.reference
    assert_equal [:permissions, :owner], approval.fields

    assert_equal approval, Net::SFTP::AttributeApproval.coerce(approval)
    coerced = Net::SFTP::AttributeApproval.coerce(:reference => "T-2", :fields => [:uid, "gid"])
    assert_kind_of Net::SFTP::AttributeApproval, coerced
    assert coerced.covers?(:gid)
    assert_nil Net::SFTP::AttributeApproval.coerce(nil)
  end

  def test_protocol_capability_sets_are_version_specific
    refute_includes Net::SFTP::Protocol::V04::Attributes.writable_keys, :mime_type
    assert_includes Net::SFTP::Protocol::V06::Attributes.writable_keys, :mime_type
    assert_includes Net::SFTP::Protocol::V04::Attributes.writable_keys, :owner
    assert_includes Net::SFTP::Protocol::V04::Attributes.writable_keys, :uid
    assert_includes Net::SFTP::Protocol::V01::Attributes.writable_keys, :owner
    assert_includes Net::SFTP::Protocol::V01::Attributes.writable_keys, :uid
  end

  def test_review_classifies_same_field_differently_by_protocol_version
    v4 = Net::SFTP::Protocol.load(stub("session", :logger => nil), 4)
    v6 = Net::SFTP::Protocol.load(stub("session", :logger => nil), 6)

    review4 = Net::SFTP::AttributeReview.build(v4, :setstat, "/p",
                                                TIME_ATTRS.merge(:mime_type => "text/plain"),
                                                policy: maintenance_policy)
    review6 = Net::SFTP::AttributeReview.build(v6, :setstat, "/p",
                                               TIME_ATTRS.merge(:mime_type => "text/plain"),
                                               policy: maintenance_policy)

    assert_equal 4, review4.protocol_version
    assert_equal [:mime_type], review4.unsupported_fields
    assert_equal :unsupported, review4.decisions[:mime_type]
    assert_equal :allowed, review4.decisions[:mtime]
    refute review4.submittable?

    assert_empty review6.unsupported_fields
    assert_equal :approval_required, review6.decisions[:mime_type]
    assert_equal [:mime_type], review6.approval_required_fields
    refute review6.submittable?
  end

  def test_enforce_raises_capability_error_distinct_from_approval_rejection
    v4 = Net::SFTP::Protocol.load(stub("session", :logger => nil), 4)
    review = Net::SFTP::AttributeReview.build(v4, :setstat, "/p",
                                               TIME_ATTRS.merge(:mime_type => "text/plain"),
                                               policy: maintenance_policy)

    error = assert_raises(Net::SFTP::UnsupportedAttributeError) { review.enforce! }
    assert_equal 4, error.protocol_version
    assert_equal [:mime_type], error.unsupported_fields
    assert_kind_of Net::SFTP::AttributeOperationError, error
    refute_kind_of Net::SFTP::AttributePolicyRejected, error
    refute error.submitted?
    assert_same review, error.review
    assert_includes error.message, "does not support"
  end

  def test_enforce_raises_policy_rejection_and_marks_whole_change_unsubmitted
    v4 = Net::SFTP::Protocol.load(stub("session", :logger => nil), 4)
    review = Net::SFTP::AttributeReview.build(v4, :setstat, "/p", MIXED_ATTRS,
                                              policy: maintenance_policy)

    error = assert_raises(Net::SFTP::AttributePolicyRejected) { review.enforce! }
    assert_equal "maintenance-window", error.policy_name
    assert_equal [:owner, :permissions], error.approval_required_fields.sort
    assert_empty error.denied_fields
    assert_equal [:atime, :mtime], review.allowed_fields.sort
    refute error.submitted?
    assert_same review, error.review
    assert_includes error.message, "entire change was not submitted"

    report = review.to_h
    assert_equal :setstat, report[:operation]
    assert_equal "/p", report[:target]
    assert_equal 4, report[:protocol_version]
    assert_equal [:owner, :permissions], report[:approval_required_fields].sort
    assert_equal false, report[:submittable]
  end

  def test_presented_approval_makes_gated_request_submittable
    v4 = Net::SFTP::Protocol.load(stub("session", :logger => nil), 4)
    approval = Net::SFTP::AttributeApproval.new(:reference => "CHG-1", :fields => %i[permissions owner group])
    attrs = { :mtime => T1, :permissions => 0644, :owner => "deploy", :group => "ops" }
    review = Net::SFTP::AttributeReview.build(v4, :setstat, "/p", attrs,
                                              policy: maintenance_policy, approval: approval)

    assert_equal %i[mtime owner permissions group].sort, review.allowed_fields.sort
    assert review.submittable?
    assert_same review, review.enforce!
  end

  def test_without_policy_capability_check_still_runs
    v4 = Net::SFTP::Protocol.load(stub("session", :logger => nil), 4)

    allowed = Net::SFTP::AttributeReview.build(v4, :setstat, "/p",
                                                { :mtime => T1, :permissions => 0644 })
    assert allowed.submittable?
    allowed.enforce!

    unsupported = Net::SFTP::AttributeReview.build(v4, :setstat, "/p", { :mime_type => "x" })
    assert_raises(Net::SFTP::UnsupportedAttributeError) { unsupported.enforce! }
  end

  def test_public_aliases_are_available
    assert_equal Net::SFTP::AttributePolicy, Net::SFTP::AttributeRule
    assert_equal Net::SFTP::AttributePolicyRejected, Net::SFTP::AttributeApprovalDenied
    assert_equal Net::SFTP::UnsupportedAttributeError, Net::SFTP::AttributeNotSupportedError
  end

  #-- Session path entry (#setstat) -----------------------------------------

  [4, 6].each do |version|
    define_method("test_v#{version}_session_policy_allows_path_time_update_and_encodes_it") do
      expect_sftp_session(:server_version => version, :client_version => version) do |channel|
        channel.sends_packet(FXP_SETSTAT, :long, 0, :string, "/maint/window-file",
                             :long, 0x28, :byte, 1, :int64, T0, :int64, T1)
        channel.gets_packet(FXP_STATUS, :long, 0, :long, 0)
      end

      sftp = nil
      assert_scripted do
        sftp = scripted_policy_session(version)
        sftp.connect!
        response = sftp.setstat!("/maint/window-file", TIME_ATTRS)
        assert response.ok?
      end

      review = sftp.attribute_reviews.last
      assert_equal :setstat, review.operation
      assert_equal "/maint/window-file", review.target
      assert_equal version, review.protocol_version
      assert review.submittable?
      assert_equal [:atime, :mtime], review.allowed_fields.sort
    end

    define_method("test_v#{version}_mixed_unapproved_path_request_is_rejected_before_packet") do
      expect_sftp_session(:server_version => version, :client_version => version)

      sftp = nil
      assert_scripted do
        sftp = scripted_policy_session(version)
        sftp.connect!
        error = assert_raises(Net::SFTP::AttributePolicyRejected) do
          sftp.setstat!("/maint/window-file", MIXED_ATTRS)
        end

        assert_equal [:owner, :permissions], error.approval_required_fields.sort
        refute error.submitted?
        assert_equal 1, sftp.attribute_reviews.length
        assert_equal false, sftp.attribute_reviews.last.submittable?
      end
    end
  end

  def test_v4_unsupported_field_via_session_raises_capability_error
    expect_sftp_session(:server_version => 4, :client_version => 4)

    assert_scripted do
      sftp = scripted_policy_session(4)
      sftp.connect!
      error = assert_raises(Net::SFTP::UnsupportedAttributeError) do
        sftp.setstat!("/maint/window-file", TIME_ATTRS.merge(:mime_type => "text/plain"))
      end
      assert_equal [:mime_type], error.unsupported_fields
      refute_kind_of Net::SFTP::AttributePolicyRejected, error
    end
  end

  def test_async_path_rejection_raises_at_call_time_and_creates_no_request
    expect_sftp_session(:server_version => 6, :client_version => 6)

    assert_scripted do
      sftp = scripted_policy_session(6)
      sftp.connect!
      assert_raises(Net::SFTP::AttributePolicyRejected) do
        sftp.setstat("/maint/window-file", { :permissions => 0600 })
      end
      assert_empty sftp.pending_requests
    end
  end

  def test_per_call_keyword_policy_governs_call
    expect_sftp_session(:server_version => 6, :client_version => 6) do |channel|
      channel.sends_packet(FXP_SETSTAT, :long, 0, :string, "/p",
                           :long, 0x28, :byte, 1, :int64, T0, :int64, T1)
      channel.gets_packet(FXP_STATUS, :long, 0, :long, 0)
    end

    restrictive = Net::SFTP::AttributePolicy.new(:name => "restrictive", :default => :denied)
    assert_scripted do
      sftp = Net::SFTP::Session.new(connection, 6, attribute_policy: maintenance_policy)
      sftp.connect!
      response = sftp.setstat!("/p", TIME_ATTRS, :attribute_policy => maintenance_policy)
      assert response.ok?

      # The per-call restrictive policy governs this call instead of the
      # session maintenance policy and rejects the same time fields.
      assert_raises(Net::SFTP::AttributePolicyRejected) do
        sftp.setstat!("/p", TIME_ATTRS, attribute_policy: restrictive)
      end
    end
  end

  #-- Session handle entry (#fsetstat) + Operations::File -------------------

  [4, 6].each do |version|
    define_method("test_v#{version}_handle_time_update_honors_per_call_policy") do
      expect_sftp_session(:server_version => version, :client_version => version) do |channel|
        channel.sends_packet(FXP_FSETSTAT, :long, 0, :string, "handle-1",
                             :long, 0x28, :byte, 1, :int64, T0, :int64, T1)
        channel.gets_packet(FXP_STATUS, :long, 0, :long, 0)
      end

      sftp = nil
      assert_scripted do
        sftp = Net::SFTP::Session.new(connection, version)
        sftp.connect!
        response = sftp.fsetstat!("handle-1", TIME_ATTRS, attribute_policy: maintenance_policy)
        assert response.ok?
      end

      review = sftp.attribute_reviews.last
      assert_equal :fsetstat, review.operation
      assert_equal "handle-1", review.target
      assert_equal version, review.protocol_version
      assert review.submittable?
    end

    define_method("test_v#{version}_mixed_unapproved_handle_request_is_rejected_before_packet") do
      expect_sftp_session(:server_version => version, :client_version => version)

      assert_scripted do
        sftp = scripted_policy_session(version)
        sftp.connect!
        error = assert_raises(Net::SFTP::AttributePolicyRejected) do
          sftp.fsetstat!("handle-1", MIXED_ATTRS)
        end
        assert_equal [:owner, :permissions], error.approval_required_fields.sort
        refute error.submitted?
        assert_equal :fsetstat, sftp.attribute_reviews.last.operation
      end
    end
  end

  def test_bare_keyword_attribute_pairs_are_accepted_as_attrs
    expect_sftp_session(:server_version => 6, :client_version => 6) do |channel|
      channel.sends_packet(FXP_SETSTAT, :long, 0, :string, "/p",
                           :long, 0x28, :byte, 1, :int64, T0, :int64, T1)
      channel.gets_packet(FXP_STATUS, :long, 0, :long, 0)
    end

    assert_scripted do
      sftp = Net::SFTP::Session.new(connection, 6, attribute_policy: maintenance_policy)
      sftp.connect!
      # Natural Ruby 3 keyword style: attribute pairs become the attrs hash,
      # and the session policy supplies the rule.
      response = sftp.setstat!("/p", :atime => T0, :mtime => T1)
      assert response.ok?
    end
  end

  def test_bare_policy_positional_option_is_accepted_for_fsetstat
    expect_sftp_session(:server_version => 6, :client_version => 6) do |channel|
      channel.sends_packet(FXP_FSETSTAT, :long, 0, :string, "handle-1",
                           :long, 0x28, :byte, 1, :int64, T0, :int64, T1)
      channel.gets_packet(FXP_STATUS, :long, 0, :long, 0)
    end

    assert_scripted do
      sftp = Net::SFTP::Session.new(connection, 6)
      sftp.connect!
      assert sftp.fsetstat!("handle-1", TIME_ATTRS, maintenance_policy).ok?
    end
  end

  def test_operations_file_setstat_delegates_to_guarded_fsetstat
    expect_sftp_session(:server_version => 6, :client_version => 6) do |channel|
      channel.sends_packet(FXP_FSETSTAT, :long, 0, :string, "file-handle",
                           :long, 0x28, :byte, 1, :int64, T0, :int64, T1)
      channel.gets_packet(FXP_STATUS, :long, 0, :long, 0)
    end

    assert_scripted do
      sftp = Net::SFTP::Session.new(connection, 6)
      sftp.connect!
      file = Net::SFTP::Operations::File.new(sftp, "file-handle")
      response = file.setstat(TIME_ATTRS, attribute_policy: maintenance_policy)
      assert response.ok?
    end
  end

  def test_operations_file_setstat_rejection_blocks_handle_packet
    expect_sftp_session(:server_version => 6, :client_version => 6)

    assert_scripted do
      sftp = scripted_policy_session(6)
      sftp.connect!
      file = Net::SFTP::Operations::File.new(sftp, "file-handle")
      assert_raises(Net::SFTP::AttributePolicyRejected) do
        file.setstat(TIME_ATTRS.merge(:permissions => 0644))
      end
    end
  end
end
