# frozen_string_literal: true

# Namespace for the live, reversible migration harness for ephemeral backoff
# tickets between two independent Redis servers. See +TicketMigration::Migrator+
# for the protocol and +examples/ticket_migration+ for the end-to-end drill.
module TicketMigration
end

require_relative 'ticket_migration/scripts'
require_relative 'ticket_migration/backends/fake_redis'
require_relative 'ticket_migration/ticket_store'
require_relative 'ticket_migration/migrator'
require_relative 'ticket_migration/writer'
require_relative 'ticket_migration/verifier'
