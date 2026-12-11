# frozen_string_literal: true

require "faktory/client"
require "faktory/archive/errors"
require "faktory/archive/identity"
require "faktory/archive/store"
require "faktory/archive/ledger"
require "faktory/archive/catalog"
require "faktory/archive/job"
require "faktory/archive/middleware"

module Faktory
  # Client-side coordination for directory/catalog archival across independent
  # Faktory brokers.
  #
  # The module solves the cutover collision where two catalogs from different
  # sources share the same business number on old and new brokers: every catalog
  # instance gets a unique id, every page is an accepted ledger member before
  # enqueue, results are idempotent per page, and completion receipts reconcile
  # the exact members and artifacts. It works with stock OSS Faktory (no
  # Enterprise Batch/Tracking required) and a pluggable ledger store.
  module Archive
    # Build a shared-file ledger. The path is typically on a volume shared by
    # the production containers (or the laboratory work directory).
    def self.file_ledger(path, lock_path: nil)
      Ledger.new(FileStore.new(path, lock_path: lock_path))
    end

    # In-process ledger for tests and single-process orchestration.
    def self.memory_ledger(state = nil)
      Ledger.new(MemoryStore.new(state))
    end

    # Run a block with archive context attached to any jobs pushed on this
    # thread (via Job#set or Client#push through the middleware chain).
    def self.with_context(catalog: nil, page: nil)
      old = Thread.current[:faktory_archive_context]
      Thread.current[:faktory_archive_context] = [catalog, page]
      yield
    ensure
      Thread.current[:faktory_archive_context] = old
    end
  end
end
