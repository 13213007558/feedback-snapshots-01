# frozen_string_literal: true

class AddFailureIdentityToSolidQueue < ActiveRecord::Migration[7.1]
  def change
    # Failed executions used to be identified only by their local job id, which
    # every queue database assigns from its own sequence. These columns carry
    # the identity of the underlying work item (failure_key) and of the failed
    # attempt (failure_uid) so a retry can be resolved across stores.
    add_column :solid_queue_failed_executions, :failure_key, :string, if_not_exists: true
    add_column :solid_queue_failed_executions, :failure_uid, :string, if_not_exists: true
    add_column :solid_queue_failed_executions, :updated_at, :datetime, if_not_exists: true
    add_index :solid_queue_failed_executions, :failure_key, if_not_exists: true
    add_index :solid_queue_failed_executions, :failure_uid, unique: true, if_not_exists: true

    create_table :solid_queue_failure_dispositions, if_not_exists: true do |t|
      t.string :failure_key, null: false
      t.string :business_key, null: false
      t.string :intent_key, null: false
      t.string :status, null: false
      t.bigint :job_id
      t.datetime :finished_at
      t.datetime :created_at, null: false
      t.datetime :updated_at, null: false

      t.index :business_key
      t.index [ :failure_key, :intent_key ], unique: true, name: "index_solid_queue_dispositions_on_failure_key_and_intent_key"
      t.index :job_id
    end

    create_table :solid_queue_failure_disposition_attempts, if_not_exists: true do |t|
      t.bigint :failure_disposition_id, null: false
      t.string :failure_key, null: false
      t.string :intent_key, null: false
      t.bigint :job_id, null: false
      t.datetime :created_at, null: false
      t.datetime :updated_at, null: false

      t.index [ :failure_key, :intent_key, :job_id ], unique: true, name: "index_solid_queue_disposition_attempts_on_key_and_job"
    end
  end
end
