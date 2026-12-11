# frozen_string_literal: true

require "faktory/reservation"

module Faktory
  # A UnitOfWork pairs a fetched job payload with the identity of the broker
  # that leased it and the fencing token minted for that specific lease.
  #
  # `client` is optional: the standard worker fetches through the shared
  # connection pool and leaves it nil so acknowledgements go back through the
  # pool as before.  A multi-broker (cutover) consumer passes the explicit
  # client that fetched the job so the receipt is guaranteed to return to the
  # same broker that owns the reservation.
  UnitOfWork = Struct.new(:job, :broker, :token, :client) do
    def jid
      job["jid"]
    end

    def acknowledge
      complete { |conn| conn.ack(jid) }
    end

    def fail(ex)
      complete { |conn| conn.fail(jid, ex) }
    end

    private

    def complete
      # Fence off stale or misrouted receipts.  Only the live reservation on
      # the originating broker, carrying the token from this exact FETCH, may
      # complete the job.  This keeps a late old-broker receipt from completing
      # a same-numbered, still-valid reservation on the new broker.
      reservation = Faktory.reservation_registry.validate(broker, jid, token)
      return :stale_reservation unless reservation

      begin
        if client
          yield client
        else
          Faktory.server { |conn| yield conn }
        end
        Faktory.reservation_registry.release(broker, jid)
        true
      end
    end
  end

  class Fetcher
    def initialize(options)
      @strictly_ordered_queues = !!options[:strict]
      @queues = options[:queues]
      @queues = @queues.uniq if @strictly_ordered_queues
    end

    def retrieve_work
      work = Faktory.server do |conn|
        job = conn.fetch(*queues_cmd)
        build_unit_of_work(conn, job) if job
      end
      work
    end

    # Build a broker-pinned, fenced UnitOfWork for a job fetched on the given
    # connection.  Exposed so a multi-broker consumer can fetch through an
    # explicit client and still get full reservation fencing.
    def build_unit_of_work(conn, job, client = nil)
      broker = conn.respond_to?(:broker_identity) ? conn.broker_identity : nil
      token = Faktory.reservation_registry.reserve(job["jid"], broker)
      UnitOfWork.new(job, broker, token, client)
    end

    # Creating the pop command takes into account any
    # configured queue weights. By default pop returns
    # data from the first queue that has pending elements. We
    # recreate the queue command each time we invoke pop
    # to honor weights and avoid queue starvation.
    def queues_cmd
      if @strictly_ordered_queues
        @queues
      else
        @queues.shuffle.uniq
      end
    end
  end
end
