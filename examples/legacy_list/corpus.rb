# frozen_string_literal: true

require_relative 'format'

module LegacyList
  # Builds the synthetic offline corpus used by the tests and the acceptance
  # probe.  Only the declared text length of a malformed member is inflated,
  # never the bytes actually emitted, so a parser that trusts it would have to
  # allocate far more than the input.
  module Corpus
    module_function

    # A healthy record with a text member, a legitimate empty member and a
    # second text member.
    def healthy_record(record_id, prefix = 'rec')
      entries = Wire.text_entry("#{prefix}-#{record_id}-a") +
                Wire.text_entry('') +
                Wire.text_entry("#{prefix}-#{record_id}-b")
      Wire.frame(record_id, entries)
    end

    # A healthy record whose only member is a legitimate empty item.
    def empty_only_record(record_id)
      Wire.frame(record_id, Wire.text_entry(''))
    end

    # A record whose last member's text was cut short.  The frame is honest
    # about the bytes it carries, while the member declares 4 GiB.
    def short_last_member(record_id, declared = 0xffff_ffff, available = 'tail')
      entries = Wire.text_entry('first') +
                [TAG_TEXT].pack('C') + [declared].pack('N') + available.b
      Wire.frame(record_id, entries)
    end

    # A record whose end marker never arrived: it ends exactly on a member
    # boundary.  This is distinct from a member that was cut mid-text.
    def unterminated_record(record_id)
      Wire.frame(record_id, Wire.text_entry('last'), terminated: false)
    end

    # A healthy independent record placed immediately after a malformed one.
    def successor_record(record_id)
      Wire.frame(record_id, Wire.text_entry('next') + Wire.text_entry('tag'))
    end
  end
end
