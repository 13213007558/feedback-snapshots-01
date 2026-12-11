# frozen_string_literal: true

class SolidQueue::Process < SolidQueue::Record
  include Executor, Prunable

  belongs_to :supervisor, class_name: "SolidQueue::Process", optional: true, inverse_of: :supervisees
  has_many :supervisees, class_name: "SolidQueue::Process", inverse_of: :supervisor, foreign_key: :supervisor_id

  store :metadata, coder: JSON

  class << self
    # A process row can be recreated with the same id: a migration can copy it
    # between databases, and a pruned registration can be replaced by a fresh
    # one. The token tells incarnations apart so recovery only touches the
    # claims of the process that actually held them.
    # Memoized with defined? rather than ||= so a false result (no token
    # column) doesn't re-query the schema on every poll.
    def incarnation_tracking?
      unless defined?(@incarnation_tracking)
        @incarnation_tracking = table_exists? && column_names.include?("token")
      end

      @incarnation_tracking
    end

    def generate_token
      SecureRandom.uuid
    end

    def register(**attributes)
      SolidQueue.instrument :register_process, **attributes do |payload|
        attributes = attributes.merge(last_heartbeat_at: Time.current)
        attributes[:token] ||= generate_token if incarnation_tracking?

        create!(attributes).tap do |process|
          payload[:process_id] = process.id
          payload[:process_token] = process.token
        end
      rescue Exception => error
        payload[:error] = error
        raise
      end
    end
  end

  def heartbeat
    # Clear any previous changes before locking, for example, in case a previous heartbeat
    # failed because of a DB issue and we still have the unpersisted value
    restore_attributes
    with_lock { touch(:last_heartbeat_at) }
  rescue
    # touch writes the attribute before persisting; don't let a failed
    # update leave this object claiming a heartbeat that was never persisted
    restore_attributes
    raise
  end

  def deregister(pruned: false)
    SolidQueue.instrument :deregister_process, process: self, pruned: pruned do |payload|
      destroy!

      unless supervised? || pruned
        supervisees.each(&:deregister)
      end
    rescue Exception => error
      payload[:error] = error
      raise
    end
  end

  # The incarnation token is nil on databases where the migration that adds it
  # hasn't run yet, so old and new versions can run side by side.
  def token
    has_attribute?(:token) ? self[:token] : nil
  end

  private
    def supervised?
      supervisor_id.present?
    end
end
