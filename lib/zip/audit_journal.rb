# frozen_string_literal: true

require 'digest'

require_relative 'audit_receipt'

module Zip
  # Tracks content-free changes to a Zip::File across one open/session and
  # turns them into an AuditReceipt once a write has actually succeeded.
  #
  # The journal is deliberately conservative:
  #
  # * It records only the kind of change and, for callers that approve them,
  #   the member names. Sizes, contents, CRCs and timestamps are never kept.
  # * It derives net changes from entry object identity at seal time, so a
  #   rename is recognised as the same member moving (even across a chain of
  #   renames) rather than being guessed from names.
  # * A receipt is only created by {#seal!}, which the archive calls after a
  #   write has succeeded and the written archive has been reopened. A failed
  #   write therefore never produces a new receipt.
  class AuditJournal
    # A redaction filter used when tracking is enabled without an explicit
    # disclosure policy: names are withheld, only change kinds are reported.
    REDACT_ALL = ->(_name) { false }

    attr_reader :receipt

    attr_reader :archive_id

    # Builds a journal for +archive_name+.
    #
    # Options:
    # * :public_names - Array of member names approved for disclosure.
    # * :include_name - A callable receiving a name, returning true when it
    #   may be disclosed. Takes precedence over :public_names.
    # With neither option, every name is withheld (only change kinds are
    # reported).
    def initialize(archive_name, include_name: nil, public_names: nil)
      @archive_id   = build_archive_id(archive_name)
      @include_name = build_filter(include_name, public_names)
      @base_index   = nil
      @receipt      = nil
    end

    # Records the entries present when the archive was opened. Must be
    # called before changes are made; ignored on later calls so a commit
    # (which re-reads the archive) cannot reset the baseline.
    def start(entries)
      return self if started?

      rebase!(entries)
    end

    def started?
      !@base_index.nil?
    end

    # Resets the baseline to +entries+ after a successful write, so that
    # subsequent changes in the same session are measured against the
    # archive as actually written rather than the original open.
    def rebase!(entries)
      @base_index = {}
      entries.each { |entry| @base_index[entry.object_id] = [entry, entry.name.to_s] }
      self
    end

    # Computes a version identifier for a written archive by reopening it
    # and hashing a canonical, content-free description of its directory
    # (entry names, sizes, CRCs and compression methods). Because it is
    # derived from the reopened archive, a version can only be produced for
    # content that is actually readable back; a failed or truncated write
    # yields no version.
    #
    # The description contains no entry payload, and an independent reader
    # can recompute the same value from the archive with
    # {.directory_description}.
    #
    # Returns nil for archives with no reopenable path (for example a
    # buffer-backed archive).
    def self.version_for(archive_name)
      return nil unless archive_name.kind_of?(String) && ::File.file?(archive_name)

      description = nil
      ::Zip::File.open(archive_name) do |zf|
        description = directory_description(zf.entries)
      end
      "sha256:#{Digest::SHA256.hexdigest(description)}"
    end

    # Like {.version_for}, but for an archive held in memory (e.g. the
    # StringIO returned by Zip::File#write_buffer). The buffer must be a
    # complete archive.
    def self.version_for_buffer(buffer)
      return nil if buffer.nil?

      string = buffer.respond_to?(:string) ? buffer.string : buffer.to_s
      description = nil
      ::Zip::File.open_buffer(string) do |zf|
        description = directory_description(zf.entries)
      end
      "sha256:#{Digest::SHA256.hexdigest(description)}"
    end

    # Canonical, content-free description of +entries+, used both to derive
    # and to independently verify an archive version. Only structural
    # metadata is included; names are sorted so enumeration order does not
    # matter.
    def self.directory_description(entries)
      rows = entries.map do |entry|
        [
          entry.name.to_s,
          entry.size.to_i,
          entry.crc.to_i,
          entry.compression_method.to_i
        ]
      end
      rows.sort.map { |row| row.join("\0") }.join("\n")
    end

    # Builds the receipt for the entries actually written/reopened, with
    # +version+ identifying that written archive. Does not raise for
    # ordinary input; an unchanged archive yields an empty receipt.
    def seal!(entries, version)
      changes = seal_changes(entries).map do |kind, from, to|
        AuditReceipt::Change.new(
          kind: kind,
          from: disclose(from),
          to:   disclose(to)
        )
      end
      @receipt = AuditReceipt.new(
        archive_id: @archive_id,
        version:    version,
        changes:    changes
      )
    end

    private

    def build_filter(include_name, public_names)
      return include_name if include_name
      return REDACT_ALL if public_names.nil?

      allowed = public_names.map(&:to_s)
      ->(name) { allowed.include?(name.to_s) }
    end

    def build_archive_id(archive_name)
      "sha256:#{Digest::SHA256.hexdigest(archive_name.to_s)}"
    end

    def disclose(name)
      return nil if name.nil?

      @include_name.call(name) ? name : nil
    rescue StandardError
      nil
    end

    # Compares baseline entry objects with the current entries by identity.
    #
    # * An entry object present now but not at the baseline is :added.
    # * An entry object present at the baseline under a different name is
    #   :renamed (its baseline name is the source, its current name the
    #   destination).
    # * A baseline entry object with no surviving counterpart is :removed.
    #
    # A same-name removal paired with a same-name addition (a replace) is
    # collapsed, since the structural member set is unchanged.
    def seal_changes(entries)
      return [] unless started?

      changes = []
      seen = {}
      current_ids = {}

      entries.each do |entry|
        current_ids[entry.object_id] = true
        base = @base_index[entry.object_id]
        if base.nil?
          changes << [:added, nil, entry.name.to_s]
        else
          seen[entry.object_id] = true
          old_name = base[1]
          new_name = entry.name.to_s
          changes << [:renamed, old_name, new_name] unless old_name == new_name
        end
      end

      @base_index.each do |object_id, (_, old_name)|
        next if seen[object_id]
        next if current_ids[object_id]

        changes << [:removed, old_name, nil]
      end

      collapse_replacements(changes)
      sort_changes(changes)
    end

    def collapse_replacements(changes)
      removed = changes.select { |kind, _, _| kind == :removed }.map { |_, from, _| from }
      added   = changes.select { |kind, _, _| kind == :added }.map { |_, _, to| to }

      (removed & added).each do |name|
        changes.delete([:removed, name, nil])
        changes.delete([:added, nil, name])
      end
      changes
    end

    CHANGE_ORDER = %i[renamed removed added].freeze

    def sort_changes(changes)
      changes.sort_by do |kind, from, to|
        [CHANGE_ORDER.index(kind), from || to || '']
      end
    end
  end
end
