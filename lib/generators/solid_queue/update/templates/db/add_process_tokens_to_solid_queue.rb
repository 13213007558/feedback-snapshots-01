class AddProcessTokensToSolidQueue < ActiveRecord::Migration[7.1]
  def change
    # Fresh installs create these with the base schema, so skip anything that
    # already exists. Both columns are nullable: processes and claims registered
    # before the migration ran have no token, and keep working under their id.
    add_column :solid_queue_processes, :token, :string, if_not_exists: true
    add_index :solid_queue_processes, :token, if_not_exists: true

    add_column :solid_queue_claimed_executions, :process_token, :string, if_not_exists: true
    add_index :solid_queue_claimed_executions, :process_token, if_not_exists: true
  end
end
