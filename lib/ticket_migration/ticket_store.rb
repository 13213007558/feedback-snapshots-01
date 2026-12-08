# frozen_string_literal: true

require 'securerandom'
require 'thread'

require_relative 'scripts'

module TicketMigration
  # Application-facing ticket API on top of either backend. Every mutating call
  # funnels through one of the atomic Lua primitives and returns a {Receipt} that
  # records what the server actually did, including the authority epoch in which
  # it happened. The receipt is the client-side source of truth the acceptance
  # checks compare against the server's PEXPIRETIME.
  class TicketStore
    # A single client-side record of an acknowledged operation.
    # +alive_at_withdraw+ is only set on withdraw receipts.
    Receipt = Struct.new(:id, :op, :key, :ok, :expire_at, :created, :at_ms,
                         :epoch, :alive_at_withdraw, keyword_init: true)

    attr_reader :backend, :receipts
    attr_accessor :epoch_provider

    # @param backend [FakeRedis, Backends::RedisBackend]
    # @param epoch [#call] returns the current authority epoch as an Integer
    def initialize(backend, epoch: -> { 1 })
      @backend = backend
      @epoch_provider = epoch
      @receipts = []
      @mutex = Mutex.new
    end

    def name
      @backend.name
    end

    def current_epoch
      @epoch_provider.call.to_i
    end

    # The epoch of the most recent successful upsert touching +key+ on this side,
    # defaulting to the current epoch when there is no local receipt. Used as the
    # source epoch fencing value during a merge.
    def receipt_epoch(key)
      latest = @mutex.synchronize do
        @receipts.select { |r| r.key == key && r.op != :withdraw && r.ok }
                 .max_by(&:at_ms)
      end
      latest ? latest.epoch : current_epoch
    end

    # Create a ticket that expires at an absolute wall-clock instant.
    def create(key, value, absolute_expire_at)
      invoke_upsert(:create, key, value, absolute_expire_at)
    end

    # Extend a ticket's deadline to a later absolute instant. An earlier instant
    # is rejected server-side (GT), so renewals never shorten a promise.
    def renew(key, value, absolute_expire_at)
      invoke_upsert(:renew, key, value, absolute_expire_at)
    end

    # Withdraw a ticket. Idempotent: withdrawing an already-dead ticket still
    # raises the epoch tombstone, so it can never be revived by a later merge.
    def withdraw(key)
      receipt_id = new_receipt_id
      epoch = current_epoch
      alive, = @backend.withdraw_ticket(key, receipt_id, epoch)
      record(Receipt.new(
               id: receipt_id, op: :withdraw, key: key, ok: true,
               expire_at: nil, created: false, at_ms: @backend.now_ms,
               epoch: epoch, alive_at_withdraw: alive == 1
             ))
    end

    def get(key)
      @backend.get(key)
    end

    def deadline_of(key)
      @backend.deadline_of(key)
    end

    def tomb_epoch(key)
      @backend.tomb_epoch(key)
    end

    def tombstoned?(key)
      @backend.tombstoned?(key)
    end

    def alive?(key)
      @backend.alive?(key)
    end

    private

    def invoke_upsert(op, key, value, absolute_expire_at)
      receipt_id = new_receipt_id
      epoch = current_epoch
      ok, expire_at, created, = @backend.upsert_ticket(
        key, value, absolute_expire_at, receipt_id, epoch
      )
      record(Receipt.new(
               id: receipt_id, op: op, key: key, ok: ok == 1,
               expire_at: expire_at, created: created == 1,
               at_ms: @backend.now_ms, epoch: epoch
             ))
    end

    def record(receipt)
      @mutex.synchronize { @receipts << receipt }
      receipt
    end

    def new_receipt_id
      SecureRandom.hex(8)
    end
  end
end
