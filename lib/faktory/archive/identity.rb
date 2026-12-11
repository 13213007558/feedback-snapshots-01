# frozen_string_literal: true

require "digest"
require "securerandom"
require "time"

module Faktory
  module Archive
    # Raised when archive correlation data is missing or does not match
    # the catalog instance that accepted a page.
    class IdentityError < ArchiveError
    end

    ##
    # CatalogRef is the stable identity of one archival catalog *instance*.
    #
    # A business-visible catalog number (+number+, e.g. "0007") is only unique
    # inside one +source+ on one broker +side+. During a broker cutover two
    # independent businesses can run catalogs with the same number on the old
    # and new brokers at the same time. Aggregating pages by +number+ alone
    # therefore mixes two catalogs.
    #
    # Every catalog instance is minted a globally unique +id+ (a UUID) when it
    # is accepted. That id, not the number, is the correlation key carried by
    # every page job and every result receipt.
    class CatalogRef
      attr_reader :id, :number, :source, :side, :generation, :opened_at

      def initialize(id:, number:, source:, side:, generation: 1, opened_at: nil)
        @id = id.to_s
        @number = number.to_s
        @source = source.to_s
        @side = side.to_s
        @generation = generation.to_i
        @opened_at = opened_at || Time.now.utc.iso8601
        raise IdentityError, "catalog id is required" if @id.empty?
        raise IdentityError, "catalog number is required" if @number.empty?
      end

      # Accept a new catalog instance. +id+ is minted here so two catalogs
      # with the same number can never share a correlation key.
      def self.open(number:, source:, side:, generation: 1, id: SecureRandom.uuid)
        new(id: id, number: number, source: source, side: side, generation: generation)
      end

      def self.from_h(hash)
        return nil if hash.nil? || hash.empty?
        new(
          id: hash["id"] || hash[:id],
          number: hash["number"] || hash[:number],
          source: hash["source"] || hash[:source],
          side: hash["side"] || hash[:side],
          generation: hash["generation"] || hash[:generation] || 1,
          opened_at: hash["opened_at"] || hash[:opened_at]
        )
      rescue IdentityError
        nil
      end

      def to_h
        {
          "id" => id,
          "number" => number,
          "source" => source,
          "side" => side,
          "generation" => generation,
          "opened_at" => opened_at
        }
      end
      alias_method :to_hash, :to_h

      # The key used for ledger records and summary aggregation.
      def key
        id
      end

      # Human-readable but still unambiguous location of the catalog.
      def location
        "#{source}/#{side}##{number}@g#{generation}"
      end

      def same_instance?(other)
        other.is_a?(CatalogRef) && other.id == id
      end

      def ==(other)
        same_instance?(other)
      end
      alias_method :eql?, :==

      def hash
        id.hash
      end

      def inspect
        "#<Faktory::Archive::CatalogRef #{location} id=#{id[0, 8]}>"
      end

      # Stamp the catalog identity onto a Faktory job payload's +custom+ hash.
      def stamp(payload)
        payload["custom"] ||= {}
        payload["custom"][CATALOG_CUSTOM_KEY] = to_h
        payload
      end
    end

    ##
    # PageRef identifies one follow-up page derived from a catalog's read
    # directory entries. +page_key+ is deterministic within the catalog so a
    # redelivered or repeated receipt collapses to one unique result.
    class PageRef
      attr_reader :catalog_id, :page_key, :seq, :entry_id

      def initialize(catalog_id:, page_key:, seq:, entry_id: nil)
        @catalog_id = catalog_id.to_s
        @page_key = page_key.to_s
        @seq = seq.to_i
        @entry_id = entry_id.to_s if entry_id
        raise IdentityError, "page key is required" if @page_key.empty?
      end

      # Build the reference for page sequence +seq+. When the directory entry
      # has a stable +entry_id+ it is used in the key so re-reading the same
      # entry yields the same page identity; otherwise the sequence is used.
      def self.for(catalog, seq, entry_id: nil)
        seq_i = seq.to_i
        entry = entry_id.nil? ? format("%04d", seq_i) : entry_id.to_s
        key = "#{catalog.id}:#{entry}"
        new(catalog_id: catalog.id, page_key: key, seq: seq_i, entry_id: entry)
      end

      def self.from_h(hash)
        return nil if hash.nil? || hash.empty?
        new(
          catalog_id: hash["catalog_id"] || hash[:catalog_id],
          page_key: hash["page_key"] || hash[:page_key],
          seq: hash["seq"] || hash[:seq] || 0,
          entry_id: hash["entry_id"] || hash[:entry_id]
        )
      end

      def to_h
        {
          "catalog_id" => catalog_id,
          "page_key" => page_key,
          "seq" => seq,
          "entry_id" => entry_id
        }
      end
      alias_method :to_hash, :to_h

      # A stable 24-hex jid (Faktory's expected jid shape) derived from the
      # page key, for applications that want deterministic job identities.
      def stable_jid
        Digest::SHA256.hexdigest(page_key)[0, 24]
      end

      def ==(other)
        other.is_a?(PageRef) && other.page_key == page_key && other.catalog_id == catalog_id
      end
      alias_method :eql?, :==

      def hash
        page_key.hash
      end

      def inspect
        "#<Faktory::Archive::PageRef #{page_key} seq=#{seq}>"
      end

      def stamp(payload)
        payload["custom"] ||= {}
        payload["custom"][PAGE_CUSTOM_KEY] = to_h
        payload
      end
    end

    CATALOG_CUSTOM_KEY = "archive_catalog"
    PAGE_CUSTOM_KEY = "archive_page"
  end
end
