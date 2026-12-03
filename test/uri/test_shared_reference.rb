# frozen_string_literal: true
require 'test/unit'
require 'uri'
require 'uri/shared_reference'

class URI::TestSharedReference < Test::Unit::TestCase
  HTTPS_KEY = 'helpdesk-key-2026-11'
  OPS_KEY = 'operations-key-2026-11'
  PURPOSE = 'duplicate-ticket-correlation'

  def setup
    @https_profile = URI::SharedReference::HTTPSProfile.new(
      public_query_keys: %w[tab view],
      identity_query_keys: %w[case]
    )
    @ldap_profile = URI::SharedReference::LDAPProfile.new(
      public_components: %i[dn attributes scope],
      identity_components: %i[dn scope filter]
    )

    @helpdesk = URI::SharedReference::Team.new(
      'helpdesk', secret: HTTPS_KEY, authorization_version: 'grant-v1'
    )
    @ops = URI::SharedReference::Team.new(
      'operations', secret: OPS_KEY, authorization_version: 'grant-v1'
    )

    @https_uri = URI.parse(
      'https://tickets.support.test/cases/4711' \
      '?case=4711&trace=internal-77&tab=notes'
    )
    @https_other_trace = URI.parse(
      'https://tickets.support.test/cases/4711' \
      '?case=4711&trace=other-internal&view=full'
    )
    @https_other_case = URI.parse(
      'https://tickets.support.test/cases/4712' \
      '?case=4712&trace=internal-77&tab=notes'
    )

    @ldap_uri = URI.parse(
      'ldap://directory.support.test/ou=people,dc=support,dc=test' \
      '?cn,mail?sub?(uid=4711)'
    )
    @ldap_fewer_attributes = URI.parse(
      'ldap://directory.support.test/ou=people,dc=support,dc=test' \
      '?cn?sub?(uid=4711)'
    )
    @ldap_other_scope = URI.parse(
      'ldap://directory.support.test/ou=people,dc=support,dc=test' \
      '?cn,mail?one?(uid=4711)'
    )
    @ldap_other_filter = URI.parse(
      'ldap://directory.support.test/ou=people,dc=support,dc=test' \
      '?cn,mail?sub?(uid=4712)'
    )
  end

  def issue(uri, team: @helpdesk, profile: @https_profile)
    URI::SharedReference.issue(uri, team: team, purpose: PURPOSE, profile: profile)
  end

  def test_plain_uri_serialization_retains_internal_parameters
    assert_equal(
      'https://tickets.support.test/cases/4711' \
      '?case=4711&trace=internal-77&tab=notes',
      @https_uri.to_s
    )
    assert_equal('case=4711&trace=internal-77&tab=notes', @https_uri.query)

    assert_equal(
      'ldap://directory.support.test/ou=people,dc=support,dc=test' \
      '?cn,mail?sub?(uid=4711)',
      @ldap_uri.to_s
    )
    assert_equal('(uid=4711)', @ldap_uri.filter)
  end

  def test_ticket_representation_has_no_internal_query_values
    reference = issue(@https_uri)
    ticket = reference.to_ticket

    assert_equal('https://tickets.support.test/cases/4711?tab', ticket['label'])
    assert_equal(reference.correlation_id, ticket['correlation_id'])
    assert_equal(PURPOSE, ticket['purpose'])
    assert_equal('helpdesk', ticket['team'])
    assert_equal('grant-v1', ticket['authorization_version'])

    rendered = ticket.inspect
    refute_match(/internal-77/, rendered)
    refute_match(/case=4711/, rendered)
    refute_match(/notes/, rendered)
    refute_match(/trace/, rendered)
    assert_equal('https://tickets.support.test/cases/4711?tab', reference.to_s)
  end

  def test_public_label_lists_only_registered_https_option_names
    reference = issue(@https_uri)

    assert_equal('https://tickets.support.test/cases/4711?tab', reference.label)
    assert_equal('https://tickets.support.test/cases/4711?view', issue(@https_other_trace).label)

    # An empty path and the default HTTPS port are rendered consistently.
    assert_equal('https://plain.support.test/', issue(URI.parse('https://plain.support.test')).label)
    assert_equal('https://alt.support.test:8443/x', issue(URI.parse('https://alt.support.test:8443/x')).label)
  end

  def test_non_identity_parameter_change_keeps_correlation
    base = issue(@https_uri)
    changed = issue(@https_other_trace)

    assert_equal(base.correlation_id, changed.correlation_id)
    assert base.same_resource?(changed)
    assert_equal(base.group_key, changed.group_key)

    # The public label may change while the correlation basis stays the same.
    refute_equal(base.label, changed.label)
  end

  def test_identity_parameter_change_yields_new_correlation
    base = issue(@https_uri)
    other_case = issue(@https_other_case)

    refute_equal(base.correlation_id, other_case.correlation_id)
    refute base.same_resource?(other_case)

    other_path = issue(URI.parse('https://tickets.support.test/cases/4712?case=4711&trace=internal-77'))
    refute_equal(base.correlation_id, other_path.correlation_id)

    other_host = issue(URI.parse('https://archive.support.test/cases/4711?case=4711&trace=internal-77'))
    refute_equal(base.correlation_id, other_host.correlation_id)
  end

  def test_teams_cannot_correlate_the_same_resource
    helpdesk = issue(@https_uri, team: @helpdesk)
    ops = issue(@https_uri, team: @ops)

    refute_equal(helpdesk.correlation_id, ops.correlation_id)
    refute helpdesk.same_resource?(ops)

    # Neither identifier can be derived from the other team's name alone.
    refute_match(/\A#{Regexp.escape(helpdesk.correlation_id)}\z/, ops.to_ticket.inspect)
  end

  def test_purpose_separates_identifiers
    duplicate = issue(@https_uri)
    security = URI::SharedReference.issue(
      @https_uri, team: @helpdesk, purpose: 'security-review', profile: @https_profile
    )

    refute_equal(duplicate.correlation_id, security.correlation_id)
    refute duplicate.same_resource?(security)
  end

  def test_revoked_authorization_version_does_not_reuse_identifier
    old = issue(@https_uri)
    same_again = issue(@https_uri)
    assert_equal(old.correlation_id, same_again.correlation_id)

    @helpdesk.authorization_version = 'grant-v2'
    after_revocation = issue(@https_uri)

    refute_equal(old.correlation_id, after_revocation.correlation_id)
    refute old.same_resource?(after_revocation)
    assert_equal('grant-v2', after_revocation.authorization_version)

    # The new version is deterministic and stable for further duplicates.
    again = issue(@https_uri)
    assert_equal(after_revocation.correlation_id, again.correlation_id)

    # A revoked version cannot be reinstalled to resurrect old identifiers.
    assert_raise(URI::SharedReference::ConfigurationError) do
      @helpdesk.authorization_version = 'grant-v1'
    end
    assert_equal('grant-v2', @helpdesk.authorization_version)
  end

  def test_other_team_is_unaffected_by_one_revocation
    before = issue(@https_uri, team: @ops)
    @helpdesk.rotate_authorization!('grant-v2')

    after = issue(@https_uri, team: @ops)
    assert_equal(before.correlation_id, after.correlation_id)
  end

  def test_ldap_public_label_excludes_filter_and_extensions
    reference = issue(@ldap_uri, profile: @ldap_profile)

    assert_equal(
      'ldap://directory.support.test/ou=people,dc=support,dc=test?cn,mail?sub',
      reference.label
    )
    rendered = reference.to_ticket.inspect
    refute_match(/uid=4711/, rendered)
    refute_match(/filter/i, rendered)

    # Attributes are public, so a changed attribute list is visible.
    assert_equal(
      'ldap://directory.support.test/ou=people,dc=support,dc=test?cn?sub',
      issue(@ldap_fewer_attributes, profile: @ldap_profile).label
    )
  end

  def test_ldap_non_identity_search_component_keeps_correlation
    base = issue(@ldap_uri, profile: @ldap_profile)
    changed = issue(@ldap_fewer_attributes, profile: @ldap_profile)

    assert_equal(base.correlation_id, changed.correlation_id)
    assert base.same_resource?(changed)
    refute_equal(base.label, changed.label)

    extensions_only = issue(
      URI.parse(
        'ldap://directory.support.test/ou=people,dc=support,dc=test' \
        '?cn,mail?sub?(uid=4711)??x-client=internal'
      ),
      profile: @ldap_profile
    )
    assert_equal(base.correlation_id, extensions_only.correlation_id)
    refute_match(/x-client/, extensions_only.label)
    refute_match(/x-client/, extensions_only.to_ticket.inspect)
  end

  def test_ldap_identity_search_component_change_yields_new_correlation
    base = issue(@ldap_uri, profile: @ldap_profile)

    assert_not_equal(base.correlation_id, issue(@ldap_other_scope, profile: @ldap_profile).correlation_id)
    assert_not_equal(base.correlation_id, issue(@ldap_other_filter, profile: @ldap_profile).correlation_id)

    other_dn = issue(
      URI.parse(
        'ldap://directory.support.test/ou=staff,dc=support,dc=test' \
        '?cn,mail?sub?(uid=4711)'
      ),
      profile: @ldap_profile
    )
    assert_not_equal(base.correlation_id, other_dn.correlation_id)
  end

  def test_ldap_teams_are_unlinkable
    helpdesk = issue(@ldap_uri, profile: @ldap_profile)
    ops = issue(@ldap_uri, team: @ops, profile: @ldap_profile)

    refute_equal(helpdesk.correlation_id, ops.correlation_id)
    refute helpdesk.same_resource?(ops)
  end

  def test_original_uri_object_remains_usable_after_issuing
    original = @https_uri.dup
    before = original.to_s

    reference = issue(@https_uri)
    @https_uri.path = '/cases/9999' # mutate the caller's copy only

    assert_equal(before, original.to_s)
    assert_equal('tickets.support.test', original.host)
    assert_equal(443, original.port)
    assert_kind_of(URI::HTTPS, original)
    assert_equal('https://tickets.support.test/cases/4711?tab', reference.public_label)
  end

  def test_fragment_and_userinfo_are_not_part_of_identity_or_label
    with_suffix = URI.parse(
      'https://tickets.support.test/cases/4711?case=4711&trace=internal-77&tab=notes#note-1'
    )
    base = issue(@https_uri)
    suffixed = issue(with_suffix)

    assert_equal(base.correlation_id, suffixed.correlation_id)
    assert_equal(base.label, suffixed.label)
    refute_match(/#note/, suffixed.label)
  end

  def test_profile_rejects_other_schemes
    assert_raise(URI::SharedReference::UnsupportedURIError) do
      issue(@ldap_uri, profile: @https_profile)
    end
    assert_raise(URI::SharedReference::UnsupportedURIError) do
      issue(@https_uri, profile: @ldap_profile)
    end
  end

  def test_ldap_profile_refuses_private_public_components
    assert_raise(URI::SharedReference::ConfigurationError) do
      URI::SharedReference::LDAPProfile.new(
        public_components: %i[dn filter],
        identity_components: %i[dn filter]
      )
    end
  end

  def test_team_secret_is_not_exposed
    refute_respond_to(@helpdesk, :secret)
    refute_match(/#{Regexp.escape(HTTPS_KEY)}/, @helpdesk.inspect)
    refute_match(/#{Regexp.escape(HTTPS_KEY)}/, issue(@https_uri).inspect)
  end

  def test_ldap_profile_rejects_string_filter_as_public
    assert_raise(URI::SharedReference::ConfigurationError) do
      URI::SharedReference::LDAPProfile.new(
        public_components: %w[dn filter],
        identity_components: %w[dn]
      )
    end
  end

  def test_reference_is_immutable
    reference = issue(@https_uri)
    assert_predicate reference, :frozen?
    assert_raise(FrozenError) { reference.instance_variable_set(:@public_label, 'x') }
  end

  def test_acceptance_sequence_for_two_local_ticket_teams
    # 1. The ordinary URI serialization still carries every internal option,
    #    and the original object is what a connection caller would use.
    original = URI.parse(
      'https://tickets.support.test/cases/4711' \
      '?case=4711&trace=internal-77&tab=notes'
    )
    assert_equal(
      'https://tickets.support.test/cases/4711' \
      '?case=4711&trace=internal-77&tab=notes',
      original.to_s
    )

    # 2. Each team's ticket representation is written independently.
    helpdesk = issue(original, team: @helpdesk)
    operations = issue(original, team: @ops)
    helpdesk_ticket = helpdesk.to_ticket
    operations_ticket = operations.to_ticket

    assert_equal('helpdesk', helpdesk_ticket['team'])
    assert_equal('operations', operations_ticket['team'])
    assert_equal(helpdesk.correlation_id, helpdesk_ticket['correlation_id'])
    assert_equal(operations.correlation_id, operations_ticket['correlation_id'])

    [helpdesk_ticket, operations_ticket].each do |ticket|
      refute_match(/internal-77/, ticket.inspect)
      refute_match(/trace/, ticket.inspect)
      refute_match(/tab=notes/, ticket.inspect)
      assert_equal('https://tickets.support.test/cases/4711?tab', ticket['label'])
    end

    # 3. The same resource groups within each team, never across teams.
    assert helpdesk.same_resource?(issue(@https_other_trace, team: @helpdesk))
    assert operations.same_resource?(issue(@https_other_trace, team: @ops))
    refute helpdesk.same_resource?(operations)
    refute_equal(helpdesk.group_key, operations.group_key)

    # 4. Changing only a non-identity option keeps the same identifier.
    changed_non_identity = issue(
      URI.parse(
        'https://tickets.support.test/cases/4711' \
        '?case=4711&trace=second-internal&view=timeline'
      ),
      team: @helpdesk
    )
    assert_equal(helpdesk.correlation_id, changed_non_identity.correlation_id)
    assert_equal(helpdesk.group_key, changed_non_identity.group_key)

    # 5. Changing a field that does identify the resource yields a new one.
    changed_identity = issue(@https_other_case, team: @helpdesk)
    refute_equal(helpdesk.correlation_id, changed_identity.correlation_id)
    refute helpdesk.same_resource?(changed_identity)

    # 6. Switching one team's authorization version invalidates reuse.
    @ops.authorization_version = 'grant-v2'
    reissued = issue(original, team: @ops)
    refute_equal(operations.correlation_id, reissued.correlation_id)
    refute operations.same_resource?(reissued)

    # The other team's record is untouched.
    assert_equal(helpdesk.correlation_id, issue(original, team: @helpdesk).correlation_id)
  end

  def test_acceptance_sequence_for_ldap_search
    original = URI.parse(
      'ldap://directory.support.test/ou=people,dc=support,dc=test' \
      '?cn,mail?sub?(uid=4711)'
    )
    assert_equal(
      'ldap://directory.support.test/ou=people,dc=support,dc=test' \
      '?cn,mail?sub?(uid=4711)',
      original.to_s
    )
    assert_equal('(uid=4711)', original.filter)

    helpdesk = issue(original, profile: @ldap_profile)
    operations = issue(original, team: @ops, profile: @ldap_profile)

    ticket = helpdesk.to_ticket
    assert_equal(
      'ldap://directory.support.test/ou=people,dc=support,dc=test?cn,mail?sub',
      ticket['label']
    )
    refute_match(/4711/, ticket.inspect)

    # A different attribute list changes the visible label but not identity.
    changed_attributes = issue(
      URI.parse(
        'ldap://directory.support.test/ou=people,dc=support,dc=test' \
        '?sn,telephoneNumber?sub?(uid=4711)'
      ),
      profile: @ldap_profile
    )
    assert_equal(helpdesk.correlation_id, changed_attributes.correlation_id)
    refute_equal(ticket['label'], changed_attributes.label)

    # Filter and scope are part of the search's resource identity.
    changed_filter = issue(
      URI.parse(
        'ldap://directory.support.test/ou=people,dc=support,dc=test' \
        '?cn,mail?sub?(uid=9999)'
      ),
      profile: @ldap_profile
    )
    refute_equal(helpdesk.correlation_id, changed_filter.correlation_id)

    # Teams stay unlinkable for LDAP too.
    refute_equal(helpdesk.correlation_id, operations.correlation_id)
    refute helpdesk.same_resource?(operations)
  end

  def test_convenience_entry_points_match
    direct = URI::SharedReference.issue(
      @https_uri, team: @helpdesk, purpose: PURPOSE, profile: @https_profile
    )
    generic = @https_uri.shared_reference(
      team: @helpdesk, purpose: PURPOSE, profile: @https_profile
    )
    module_method = URI.shared_reference(
      @https_uri, team: @helpdesk, purpose: PURPOSE, profile: @https_profile
    )

    assert_equal(direct.correlation_id, generic.correlation_id)
    assert_equal(direct.correlation_id, module_method.correlation_id)
    assert_equal(direct.label, generic.label)
  end
end
