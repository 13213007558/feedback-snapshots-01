# frozen_string_literal: true

require "rails/generators/active_record"

module Doorkeeper
  module OpenidConnect
    # Adds the `auth_time` / `auth_time_captured` columns to
    # `oauth_access_grants` and `oauth_access_tokens` for applications that
    # were installed before they were introduced. New installations already
    # get the columns via the regular install migration (see
    # MigrationGenerator), so this generator is only needed when upgrading an
    # existing installation.
    class AddAuthTimeGenerator < ::Rails::Generators::Base
      include ::Rails::Generators::Migration
      source_root File.expand_path("templates", __dir__)
      desc "Adds the auth_time columns to grants and tokens (existing installs)."

      def install
        migration_template(
          "add_auth_time.rb.erb",
          "db/migrate/add_auth_time_to_doorkeeper_openid_connect.rb",
          migration_version: migration_version,
        )
      end

      def self.next_migration_number(dirname)
        ActiveRecord::Generators::Base.next_migration_number(dirname)
      end

      private

      def migration_version
        return unless ActiveRecord::VERSION::MAJOR >= 5

        "[#{ActiveRecord::VERSION::MAJOR}.#{ActiveRecord::VERSION::MINOR}]"
      end
    end
  end
end
