# frozen_string_literal: true

# Rails Rake tasks for outbox operations. Load from a Rakefile or initializer:
#   require "sidekiq/outbox/tasks"
#
#   bin/rails sidekiq:outbox:cleanup RETENTION_DAYS=14
#   bin/rails sidekiq:outbox:requeue IDS=12,15,19
#   bin/rails sidekiq:outbox:stats
begin
  require "rake"
  namespace :sidekiq do
    namespace :outbox do
      desc "Delete delivered outbox rows older than RETENTION_DAYS (default 14)"
      task cleanup: :environment do
        require "sidekiq/outbox"
        days = Integer(ENV.fetch("RETENTION_DAYS", "14"))
        deleted = Sidekiq::Outbox::Entry.cleanup!(older_than: days * 24 * 60 * 60)
        puts "Deleted #{deleted} delivered outbox rows older than #{days} days"
      end

      desc "Re-arm failed outbox rows by ID, e.g. IDS=12,15"
      task requeue: :environment do
        require "sidekiq/outbox"
        ids = ENV.fetch("IDS", "").split(",").map(&:strip).reject(&:empty?)
        raise "Provide IDS=1,2,3" if ids.empty?

        changed = Sidekiq::Outbox::Entry.requeue(ids)
        puts "Re-queued #{changed} outbox rows"
      end

      desc "Show outbox queue statistics"
      task stats: :environment do
        require "sidekiq/outbox"
        counts = Sidekiq::Outbox::Entry.group(:status).count
        names = {Sidekiq::Outbox::Entry::PENDING => "pending",
                 Sidekiq::Outbox::Entry::DELIVERED => "delivered",
                 Sidekiq::Outbox::Entry::FAILED => "failed"}
        names.each do |status, label|
          puts "#{label}=#{counts.fetch(status, 0)}"
        end
      end
    end
  end
rescue LoadError
  # Rake is optional; skip the tasks when it is not present.
end
