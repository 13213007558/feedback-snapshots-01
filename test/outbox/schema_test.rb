# frozen_string_literal: true

require_relative "outbox_helper"

class OutboxSchemaTest < Minitest::Test
  include OutboxTestSetup

  def test_create_is_idempotent
    assert Sidekiq::Outbox::Schema.create(ActiveRecord::Base.connection)
    assert ActiveRecord::Base.connection.table_exists?(Sidekiq::Outbox::Schema::TABLE_NAME)
  end

  def test_adapter_detection
    assert_equal :sqlite3, Sidekiq::Outbox::Schema.adapter_name(ActiveRecord::Base.connection)
  end

  def test_all_adapters_define_complete_statements
    %i[postgresql mysql2 sqlite3].each do |adapter|
      statements = Sidekiq::Outbox::Schema::STATEMENTS.fetch(adapter)
      sql = statements.join
      %w[jid job_class queue payload status attempts available_at claimed_by claimed_at endpoint].each do |column|
        assert_includes sql, column, "#{adapter} schema missing #{column}"
      end
    end
  end

  def test_unknown_adapter_is_detected_and_rejected_on_create
    connection = Object.new
    connection.define_singleton_method(:adapter_name) { "Oracle" }
    assert_equal :oracle, Sidekiq::Outbox::Schema.adapter_name(connection)
    assert_raises(ArgumentError) { Sidekiq::Outbox::Schema.create(connection) }
  end
end
