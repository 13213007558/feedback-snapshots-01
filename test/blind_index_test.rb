require_relative "test_helper"

class BlindIndexTest < Minitest::Test
  def setup
    User.delete_all
    MigrationUser.delete_all
    MigrationUser.compute_calls = []
    MigrationUser.interrupt_id = nil
  end

  def test_find_by
    create_user
    assert User.find_by(email: "test@example.org")
  end

  def test_find_by_string_key
    create_user
    assert User.find_by({"email" => "test@example.org"})
  end

  def test_find_or_create_by
    user = create_user
    assert_equal user, User.find_or_create_by(email: "test@example.org")
  end

  def test_find_or_create_by_create
    user = User.find_or_create_by(email: "test@example.org")
    assert_equal "test@example.org", user.email
    assert_equal user, User.find_by(email: "test@example.org")
  end

  def test_delete_by
    skip if mongoid?

    create_user
    assert_equal 1, User.delete_by(email: "test@example.org")
    assert_equal 0, User.count
  end

  def test_destroy_by
    skip if mongoid?

    user = create_user
    assert_equal [user], User.destroy_by(email: "test@example.org")
    assert_equal 0, User.count
  end

  def test_dynamic_finders
    skip if mongoid? || ActiveRecord::VERSION::STRING.to_f >= 8.1

    user = create_user
    assert User.find_by_email("test@example.org")
    assert User.find_by_id_and_email(user.id, "test@example.org")
  end

  def test_where
    create_user
    assert User.where(email: "test@example.org").first
  end

  def test_where_table
    skip if mongoid?

    create_user
    assert User.where(users: {email: "test@example.org"}).first
  end

  def test_where_array
    create_user
    create_user(email: "test2@example.org")
    key = mongoid? ? :email.in : :email
    assert_equal 2, User.where(key => ["test@example.org", "test2@example.org"]).count
  end

  def test_where_string_key
    create_user
    assert User.where({"email" => "test@example.org"}).first
  end

  def test_where_not
    skip if mongoid?

    create_user
    assert User.where.not(email: "test2@example.org").first
  end

  def test_where_not_empty
    skip if mongoid?

    create_user
    assert_nil User.where.not(email: "test@example.org").first
  end

  def test_where_does_not_mutate
    conditions = {email: "test@example.org"}
    User.where(conditions).first
    assert_equal ({email: "test@example.org"}), conditions
  end

  def test_expression
    create_user
    assert User.where(email_ci: "TEST@example.org").first
  end

  def test_expression_different_case
    create_user email: "TEST@example.org"
    assert User.where(email_ci: "test@example.org").first
  end

  def test_encode
    skip if mongoid?

    user = create_user
    assert User.find_by(email_binary: "test@example.org")
    assert_equal 32, user.email_binary_bidx.bytesize
  end

  def test_validation
    create_user
    user = User.new(email: "test@example.org")
    assert !user.valid?
    expected = mongoid? && Mongoid::VERSION.to_i < 8 ? "Email is already taken" : "Email has already been taken"
    assert_equal expected, user.errors.full_messages.first
  end

  def test_validation_case_insensitive
    create_user
    user = User.new(email: "TEST@example.org")
    assert !user.valid?
    expected = mongoid? && Mongoid::VERSION.to_i < 8 ? "Email ci is already taken" : "Email ci has already been taken"
    assert_equal expected, user.errors.full_messages.first
  end

  def test_validation_allow_blank
    User.create!(email: "")
    user = User.new(email: "")
    assert user.valid?
    assert_raises do
      user.save! # index prevents saving
    end
  end

  def test_validation_allow_blank_nil
    User.create!(email: nil)
    user = User.new(email: nil)
    assert user.valid?
    assert user.save!
  end

  def test_nil
    user = create_user(email: nil)
    assert_nil user.email_bidx
    assert User.where(email: nil).first
    assert_nil User.where(email: "").first
  end

  def test_empty_string
    user = create_user(email: "")
    assert user.email_bidx
    assert User.where(email: "").first
    assert_nil User.where(email: nil).first
  end

  def test_unset
    user = create_user
    user.email = nil
    user.save!
    assert_nil user.email_bidx
    assert User.where(email: nil).first
  end

  def test_class_method
    user = create_user
    assert_equal user.email_bidx, User.generate_email_bidx("test@example.org")
  end

  def test_key_bad_length
    error = assert_raises(BlindIndex::Error) do
      BlindIndex.generate_bidx("test@example.org", key: SecureRandom.hex(31))
    end
    assert_equal "Key must be 32 bytes (64 hex digits)", error.message
  end

  def test_key_bad_encoding
    error = assert_raises(BlindIndex::Error) do
      BlindIndex.generate_bidx("test@example.org", key: SecureRandom.hex(16))
    end
    assert_equal "Key must use binary encoding", error.message
  end

  def test_master_key_bad_length
    with_master_key(SecureRandom.hex(31)) do
      error = assert_raises(BlindIndex::Error) do
        BlindIndex.index_key(table: "users", bidx_attribute: "test")
      end
      assert_equal "Master key must be 32 bytes (64 hex digits)", error.message
    end
  end

  def test_master_key_bad_encoding
    with_master_key(SecureRandom.hex(16)) do
      error = assert_raises(BlindIndex::Error) do
        BlindIndex.index_key(table: "users", bidx_attribute: "test")
      end
      assert_equal "Master key must use binary encoding", error.message
    end
  end

  def test_inheritance
    assert_equal %i[email email_ci email_binary initials phone city rotated_city region], User.blind_indexes.keys
    assert_equal User.blind_indexes.keys + %i[child], ActiveUser.blind_indexes.keys
  end

  def test_initials
    create_user(first_name: "Test", last_name: "User")
    assert User.find_by(initials: "TU")

    user = User.last
    user.email = "test2@example.org"
    user.save!
    assert User.find_by(initials: "TU")
  end

  def test_size
    result = BlindIndex.generate_bidx("secret", key: random_key, size: 16, encode: false)
    assert_equal 16, result.bytesize
  end

  def test_invalid_size
    error = assert_raises(BlindIndex::Error) do
      BlindIndex.generate_bidx("secret", key: random_key, size: 0, encode: false)
    end
    assert_equal "Size must be between 1 and 32", error.message
  end

  def test_index_key
    index_key = BlindIndex.index_key(table: "users", bidx_attribute: "email_bidx", master_key: "0"*64)
    assert_equal "289737bab72fa97b1f4b081cef00d7b7d75034bcf3183c363feaf3e6441777bc", index_key
  end

  def test_default_algorithm
    create_user
    expected = BlindIndex.generate_bidx("test@example.org", algorithm: :argon2id, key: User.blind_indexes[:email][:key])
    assert_equal expected, User.last.email_bidx
  end

  def test_attr_encrypted
    create_user(phone: "555-555-5555")
    assert User.find_by(phone: "555-555-5555")
  end

  def test_lockbox_restore
    user = User.new
    user.email = "test@example.org"
    assert user.email
    assert user.email_ciphertext
    assert user.email_bidx
    if mongoid?
      user.reset_email!
    else
      user.restore_email!
    end
    assert_nil user.email
    assert_nil user.email_ciphertext
    assert_nil user.email_bidx
  end

  def test_set
    user = User.new
    user.email = "test@example.org"
    assert_equal User.generate_email_bidx("test@example.org"), user.email_bidx
  end

  def test_update_attribute
    user = create_user
    user.update_attribute(:email, "new@example.org")
    assert_equal User.generate_email_bidx("new@example.org"), user.email_bidx
  end

  def test_validate_false
    user = User.new
    user.email = "test@example.org"
    user.save(validate: false)
    assert_equal User.generate_email_bidx("test@example.org"), user.email_bidx
  end

  def test_backfill
    10.times do |i|
      User.create!(email: "test#{i}@example.org")
    end
    User.update_all(email_bidx: nil)

    assert_equal 0, User.where(email: "test9@example.org").count
    BlindIndex.backfill(User, columns: [:email_bidx], batch_size: 5)
    assert_equal 1, User.where(email: "test9@example.org").count
  end

  def test_backfill_relation
    10.times do |i|
      User.create!(email: "test#{i}@example.org")
    end
    last_id = User.last.id
    User.update_all(email_bidx: nil)

    assert_equal 0, User.where(email: "test9@example.org").count
    BlindIndex.backfill(User.where(id: last_id))
    assert_equal 0, User.where(email: "test8@example.org").count
    assert_equal 1, User.where(email: "test9@example.org").count
  end

  def test_backfill_bad_column
    error = assert_raises(ArgumentError) do
      BlindIndex.backfill(User, columns: [:bad])
    end
    assert_equal "Bad column: bad", error.message
  end

  def test_manual_backfill
    create_user
    User.update_all(email_bidx: nil)
    user = User.last
    assert_nil user.email_bidx
    user.compute_email_bidx
    assert user.email_bidx
  end

  def test_backfill_distinguishes_missing_blank_and_pending
    records = create_migration_records
    MigrationUser.update_all(email_bidx: nil)

    # simulate an upgrade job interrupted before its pending batch commits
    MigrationUser.interrupt_id = records[:filled].id
    assert_raises(MigrationUser::InterruptSave) do
      BlindIndex.backfill(MigrationUser, columns: [:email_bidx], batch_size: 3)
    end

    # database readback: all three index columns are nil, but the source tells them apart
    assert_nil MigrationUser.find(records[:missing].id).email
    assert_equal "", MigrationUser.find(records[:blank].id).email
    assert_equal "filled@example.org", MigrationUser.find(records[:filled].id).email
    records.each_value { |record| assert_nil MigrationUser.find(record.id).email_bidx }

    # compute calls: the pending record produced a value, the disallowed sources did not
    computed = MigrationUser.compute_calls.to_h { |call| [call[:id], call] }
    assert_equal records.values.map(&:id).sort, computed.keys.sort
    assert_nil computed[records[:missing].id][:bidx]
    assert_nil computed[records[:blank].id][:bidx]
    assert computed[records[:filled].id][:bidx]
    assert_equal "filled@example.org", computed[records[:filled].id][:source]

    # the pending value exists only in memory, so the index queries show it as unfinished
    assert_equal 0, MigrationUser.where(email: "filled@example.org").count
    assert_equal 3, MigrationUser.where(email: nil).count
    assert_empty MigrationUser.where(email: "filled@example.org").to_a

    # a completed backfill commits the pending value and real queries find it
    MigrationUser.interrupt_id = nil
    MigrationUser.compute_calls.clear
    BlindIndex.backfill(MigrationUser, columns: [:email_bidx], batch_size: 3)
    assert_equal records.values.map(&:id).sort,
      MigrationUser.compute_calls.map { |c| c[:id] }.sort
    assert_equal 1, MigrationUser.where(email: "filled@example.org").count
    assert_equal 2, MigrationUser.where(email: nil).count
    refute_nil MigrationUser.find(records[:filled].id).email_bidx
  end

  def test_backfill_leaves_disallowed_blank_sources_unindexed
    records = create_migration_records
    MigrationUser.update_all(email_bidx: nil)

    BlindIndex.backfill(MigrationUser, columns: [:email_bidx], batch_size: 3)

    # nil and blank sources go through compute but produce no index, so no value is written
    computed = MigrationUser.compute_calls.to_h { |call| [call[:id], call] }
    assert_nil computed[records[:missing].id][:bidx]
    assert_nil computed[records[:blank].id][:bidx]
    assert computed[records[:filled].id][:bidx]
    assert_nil MigrationUser.find(records[:missing].id).email_bidx
    assert_nil MigrationUser.find(records[:blank].id).email_bidx
    assert MigrationUser.find(records[:filled].id).email_bidx
  end

  def test_backfill_recomputes_but_does_not_rewrite_unindexable_rows
    records = create_migration_records

    BlindIndex.backfill(MigrationUser, columns: [:email_bidx], batch_size: 3)
    assert_equal [records[:filled].id], MigrationUser.where(email: "filled@example.org").map(&:id)

    # rows that stay nil are visited again and compute nil again, but nothing is saved
    MigrationUser.compute_calls.clear
    BlindIndex.backfill(MigrationUser, columns: [:email_bidx], batch_size: 3)
    assert_equal [records[:missing].id, records[:blank].id].sort,
      MigrationUser.compute_calls.map { |c| c[:id] }.sort
    assert_equal [records[:filled].id], MigrationUser.where(email: "filled@example.org").map(&:id)
    assert_equal 2, MigrationUser.where(email: nil).count
  end

  def test_backfill_without_columns_still_respects_source_rule
    records = create_migration_records
    MigrationUser.update_all(email_bidx: nil)

    BlindIndex.backfill(MigrationUser, batch_size: 3)

    # the migration interface without an explicit filter behaves the same for unindexable sources
    computed = MigrationUser.compute_calls.to_h { |call| [call[:id], call] }
    assert_nil computed[records[:missing].id][:bidx]
    assert_nil computed[records[:blank].id][:bidx]
    assert computed[records[:filled].id][:bidx]
    assert_nil MigrationUser.find(records[:missing].id).email_bidx
    assert_nil MigrationUser.find(records[:blank].id).email_bidx
    assert MigrationUser.find(records[:filled].id).email_bidx
  end

  def test_model_writes_and_reads_keep_working
    # model contract: setter-driven writes index non-blank values and leave allowed blanks nil
    user = MigrationUser.new(email: "test@example.org")
    assert_equal MigrationUser.generate_email_bidx("test@example.org"), user.email_bidx
    user.email = ""
    assert_nil user.email_bidx
    user.email = nil
    assert_nil user.email_bidx

    # readback and blind-index queries still resolve through the model's normal contracts
    persisted = create_migration_records
    assert_equal "filled@example.org", MigrationUser.find(persisted[:filled].id).email
    assert_equal [persisted[:filled].id], MigrationUser.where(email: "filled@example.org").map(&:id)
  end

  def test_version
    create_user(city: "Test")
    assert User.find_by(city: "Test")
  end

  def test_rotate
    user = create_user(city: "Test")
    assert user.city_bidx_v2
    assert user.city_bidx_v3
    refute_equal user.city_bidx_v2, user.city_bidx_v3

    assert User.find_by(city: "Test")

    # non-public
    assert User.find_by(rotated_city: "Test")
  end

  def test_association
    Group.delete_all
    group = Group.create!
    create_user(group: group)
    assert group.users.find_by(email: "test@example.org")
  end

  def test_joins
    skip if mongoid?

    Group.delete_all
    group = Group.create!
    create_user(group: group)
    assert Group.joins(:users).where(users: {email: "test@example.org"}).first
  end

  def test_inspect_filter_attributes
    skip if mongoid?

    previous_value = User.filter_attributes

    begin
      user = create_user
      assert_includes user.inspect, "email_bidx: [FILTERED]"

      # Active Record still shows nil for filtered attributes
      user = create_user(email: nil)
      assert_includes user.inspect, "name: nil"
    ensure
      User.filter_attributes = previous_value
    end
  end

  def test_normalizes
    skip if mongoid?

    User.create!(region: "Test")
    assert User.find_by(region: "test")
    assert User.find_by(region: "TEST")
    assert User.where(region: ["test"]).first
    assert User.where(region: ["TEST"]).first
  end

  private

  def random_key
    SecureRandom.random_bytes(32)
  end

  def with_master_key(key)
    previous_value = BlindIndex.master_key
    begin
      BlindIndex.master_key = key
      yield
    ensure
      BlindIndex.master_key = previous_value
    end
  end

  def create_user(email: "test@example.org", **attributes)
    User.create!({email: email}.merge(attributes))
  end

  def create_migration_records
    records = {
      missing: MigrationUser.create!(email: nil),
      blank: MigrationUser.create!(email: ""),
      filled: MigrationUser.create!(email: "filled@example.org")
    }
    # creation computes the index through the setter; only backfill calls matter here
    MigrationUser.compute_calls.clear
    records
  end

  def mongoid?
    defined?(Mongoid)
  end
end
