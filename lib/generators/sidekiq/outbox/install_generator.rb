# frozen_string_literal: true

require "rails/generators"
require "rails/generators/active_record"

module Sidekiq
  module Outbox
    # Rails generator: bin/rails generate sidekiq:outbox:install
    class InstallGenerator < Rails::Generators::Base
      include ActiveRecord::Generators::Migration

      source_root File.join(__dir__, "templates")

      def create_migration
        migration_template "migration.rb.erb", "db/migrate/create_sidekiq_outbox_entries.rb"
      end

      def create_initializer
        template "initializer.rb.erb", "config/initializers/sidekiq_outbox.rb"
      end

      def migration_version
        "[#{ActiveRecord::VERSION::MAJOR}.#{ActiveRecord::VERSION::MINOR}]"
      end
    end
  end
end
