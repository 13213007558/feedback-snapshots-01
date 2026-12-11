# frozen_string_literal: true

require_relative 'packaging'

module Migration
  # Cancellation that maps back to the ORIGINAL logical job by idempotency key
  # and propagates the fence epoch to every physical representation. It never
  # deletes rows: a late status from the old package is therefore unable to
  # remove the cancellation record or the new representation.
  class Canceller
    def initialize(stores:, fencer:)
      @stores = stores
      @fencer = fencer
    end

    # Returns a receipt describing the ledger outcome and every physical row
    # that was fenced.
    def cancel(idempotency_key)
      outcome = @fencer.cancel(idempotency_key)
      return outcome.merge(rows: []) unless outcome[:cancelled]

      epoch = outcome[:fence_epoch]
      rows =
        @stores.flat_map do |store|
          result =
            store.exec(
              <<~SQL,
                UPDATE public.que_jobs
                SET expired_at = now(),
                    fence_epoch = $2
                WHERE idempotency_key = $1
                  AND finished_at IS NULL
                  AND expired_at IS NULL
                RETURNING id, packaging
              SQL
              [idempotency_key, epoch],
            )
          result.map { |r| { store: store.name, id: r['id'].to_i, packaging: r['packaging'] } }
        end

      outcome.merge(rows: rows, fence_epoch: epoch)
    end
  end
end
