# frozen_string_literal: true

module Net
  class IMAP < Protocol

    # FetchReceipt records what a +FETCH+ response actually delivered.
    #
    # A completed +FETCH+ command does not prove that every requested item
    # arrived.  Servers may omit data items, answer a partial fetch with fewer
    # bytes than requested, and re-send intervals after a retry.  FetchReceipt
    # counts only the bytes that were present in a non-empty literal, merges
    # overlapping deliveries, and keeps the intervals that still need to be
    # fetched.  It stores only coverage and delivery states, never content.
    #
    # Receipts are grouped by <tt>(uidvalidity, uid, section)</tt>.  When the
    # selected mailbox's +UIDVALIDITY+ changes, old entries stay attached to
    # their old epoch: they do not complete anything in the new epoch, but they
    # remain readable for audit.
    #
    # == Recording a fetch
    #
    #   receipt = Net::IMAP::FetchReceipt.new
    #   fetched = imap.uid_fetch(42, "BODY.PEEK[1]<0.1000>", receipt: receipt)
    #   coverage = receipt.coverage(uid: 42, section: "BODY[1]")
    #   coverage.ranges   #=> [0...480] when the server returned a short literal
    #   coverage.missing  #=> [480...1000]
    #   coverage.bytes    #=> 480 (retries do not double count)
    #
    # Without an explicit plan, the receipt infers requested body intervals from
    # the command's +attr+ argument.  A whole-section request is complete only
    # after a non-empty whole-section literal arrives.  A partial request is
    # complete only for the interval that the response's offset and *actual*
    # literal bytes cover.  A <tt>NIL</tt> or empty literal records an empty
    # field but never completes an interval.
    #
    # Pass a receipt to {IMAP#uid_fetch}[rdoc-ref:Net::IMAP#uid_fetch] or
    # {IMAP#fetch}[rdoc-ref:Net::IMAP#fetch].  The return value is unchanged:
    # the usual FetchData (or UIDFetchData) array.
    #
    # == Preparing a later fetch
    #
    #   receipt.expect(uid: 42, section: "BODY[1]", ranges: 0...1000)
    #   receipt.missing(uid: 42, section: "BODY[1]") #=> [0...1000]
    #
    # #to_h contains only the mailbox epoch, message UID, section name,
    # intervals, byte count, and field states, so it is safe to persist for
    # later reconciliation or for planning the next request.
    #
    # == Mailbox epochs
    #
    # A receipt may be kept across {IMAP#select}[rdoc-ref:Net::IMAP#select].
    # Records made before a +UIDVALIDITY+ change remain available when that
    # epoch is requested explicitly, but they never complete the new epoch:
    #
    #   receipt.coverage(uid: 42, section: "BODY[1]", uidvalidity: old_uidvalidity)
    #   #=> the old epoch's coverage
    #   receipt.coverage(uid: 42, section: "BODY[1]")
    #   #=> nil until something is recorded in the new epoch
    #
    # == Field delivery states
    #
    # Non-body data items are recorded separately, as field delivery states:
    #
    # [+:received+]  the item arrived with a value
    # [+:empty+]     the item arrived as an empty string or empty list
    # [+:nil+]       the item arrived as +NIL+
    # [+:missing+]   the item was requested but never arrived
    # [+:unsupported+] the item arrived in a form the receipt doesn't classify
    #
    # Summary items such as +ENVELOPE+, +FLAGS+, or +RFC822.SIZE+ do not
    # complete any body-section interval.
    class FetchReceipt
      # An Array of FetchData (or UIDFetchData) which also exposes the
      # FetchReceipt created when <tt>receipt: true</tt> is passed to
      # Net::IMAP#fetch or Net::IMAP#uid_fetch.
      class Result < Array
        attr_reader :receipt

        def initialize(results, receipt:)
          super(results)
          @receipt = receipt
        end
      end

      # Merged, half-open <tt>[start, finish)</tt> intervals.  An empty literal
      # naturally produces no interval.
      class RangeSet # :nodoc:
        def initialize(ranges = [])
          @runs = []
          ranges.each { add _1 }
        end

        attr_reader :runs

        def add(range)
          start, finish = interval_of(range)
          add_interval start, finish
          self
        end

        def add_interval(start, finish)
          start  = Integer(start)
          finish = finish.infinite? ? Float::INFINITY : Integer(finish)
          return self if finish <= start
          merged = [start, finish]
          @runs = @runs.reject do |lo, hi|
            next false if hi < merged[0] || merged[1] < lo
            merged[0] = [lo, merged[0]].min
            merged[1] = [hi, merged[1]].max
            true
          end
          @runs << merged
          @runs.sort_by!(&:first)
          self
        end

        def union(other)
          result = dup
          other.runs.each { result.add_interval(*_1) }
          result
        end

        def gaps(range)
          start, finish = interval_of(range)
          cursor = start
          result = self.class.new
          @runs.each do |lo, hi|
            break if finish <= lo
            next  if hi <= cursor
            result.add_interval(cursor, lo) if cursor < lo
            cursor = [cursor, hi].max
            break if finish <= cursor
          end
          result.add_interval(cursor, finish) if cursor < finish
          result
        end

        def bytes
          @runs.sum { _1[1].infinite? ? 0 : _1[1] - _1[0] }
        end

        def empty? = @runs.empty?
        def clear
          @runs.clear
          self
        end

        def each_range
          return to_enum(__callee__) unless block_given?
          @runs.each do |lo, hi|
            yield (hi.infinite? ? (lo..) : (lo...hi))
          end
          self
        end

        def to_a = each_range.to_a

        def dup
          result = self.class.new
          @runs.each { result.add_interval(*_1) }
          result
        end

        private

        def interval_of(range)
          return [range, range + 1] if range.is_a?(Integer)
          raise TypeError, "expected Range, got #{range.class}" \
            unless range.is_a?(Range)
          start  = range.begin ? Integer(range.begin) : 0
          finish = range.end.nil? ? Float::INFINITY : range.end
          return [start, Float::INFINITY] if finish.infinite?
          finish = Integer(finish) - (range.exclude_end? ? 1 : 0)
          [start, finish + 1]
        end
      end

      # An immutable, content-free view for one
      # <tt>(uidvalidity, uid, section)</tt> entry.
      class Coverage
        attr_reader :uidvalidity, :uid, :section

        def initialize(uidvalidity:, uid:, section:, entry:)
          @uidvalidity = uidvalidity
          @uid        = uid
          @section    = section
          @entry      = entry
        end

        # A stable identifier for this entry, independent of its coverage.
        def key = [uidvalidity, uid, section]

        # The unique received body intervals, as half-open Ranges.
        # Retried or overlapping intervals are merged and counted once.
        def ranges = @entry[:received].each_range.to_a
        alias received_ranges ranges

        # The intervals requested by the command or by #expect.  Whole-section
        # requests appear as open-ended ranges.
        def requested_ranges = @entry[:requested].each_range.to_a
        alias requested ranges

        # The number of distinct literal bytes received.
        def bytes = @entry[:received].bytes
        alias received_bytes bytes

        # The requested intervals which are not covered yet.
        #
        # When nothing has arrived at all, the requested plan is returned as-is.
        # When a partial response arrived, only the gaps between received
        # intervals remain.
        def missing
          return [] unless requested?
          return [] if complete?
          if @entry[:whole]
            return [0..] if bytes.zero?
            last = @entry[:received].runs.last
            return [last[1]..] if last && !last[1].infinite?
            return []
          end
          return @entry[:requested].each_range.to_a if bytes.zero?
          result = RangeSet.new
          @entry[:requested].runs.each do |lo, hi|
            result = result.union(@entry[:received].gaps(
              hi.infinite? ? (lo..) : (lo...hi)
            ))
          end
          result.each_range.to_a
        end
        alias gaps missing

        # Whether an interval plan or a whole-section request was recorded.
        def requested? = !@entry[:requested].empty? || @entry[:whole]

        # +:complete+ when every requested interval received non-empty literal
        # bytes (or the whole-section literal arrived), +:partial+ when some
        # coverage was recorded but something is missing, and +:pending+ when
        # nothing has been covered.
        def complete?
          requested? or return false
          return false unless @entry[:whole] || @entry[:requested].runs.any?
          return @entry[:whole_received] if @entry[:whole]
          return false if bytes.zero?
          @entry[:requested].runs.all? do |lo, hi|
            missing_for(lo, hi).empty?
          end
        end
        alias complete complete?

        def partial? = status == :partial
        def pending? = status == :pending

        # Returns +:complete+, +:partial+, or +:pending+.
        #
        # When no interval was planned, non-empty literal bytes in a partial
        # response still produce +:partial+: a partial reply never proves that
        # the whole section arrived.
        def status
          return :complete if complete?
          bytes.zero? ? :pending : :partial
        end

        # The delivery state of a body literal: +:received+, +:empty+,
        # +:nil+, or +:unsupported+.  No value is returned.
        def literal_status = @entry[:fields][:literal]

        # A content-free summary suitable for persistence.
        def to_h
          {
            uidvalidity: uidvalidity,
            uid:         uid,
            section:     section,
            status:      status,
            ranges:      ranges,
            requested:   requested_ranges,
            bytes:       bytes,
            fields:      {literal: literal_status},
          }
        end

        def inspect
          "#<#{self.class} uidvalidity=#{uidvalidity.inspect} uid=#{uid.inspect} " \
            "section=#{section.inspect} status=#{status} bytes=#{bytes}>"
        end
        alias to_s inspect

        private

        def missing_for(lo, hi)
          range = hi.infinite? ? (lo..) : (lo...hi)
          @entry[:received].gaps(range).each_range.to_a
        end
      end

      BODY_SECTION_RE = /\A(BODY|BINARY)(?:\.PEEK)?\[([^\]\r\n]*)\](?:<(\d+(?:\.\d+)?)>)?\z/n

      # Creates an empty receipt.  When +uidvalidity+ is omitted, each fetch
      # supplies the currently selected mailbox's epoch.
      def initialize(uidvalidity: nil)
        self.uidvalidity = uidvalidity
        @entries = {}
        @fields  = {}
      end

      # The epoch used for records which do not provide one explicitly.
      attr_reader :uidvalidity

      # Changes the current epoch.  Records from the old epoch are retained but
      # no longer count toward the new epoch.
      def uidvalidity=(uidvalidity)
        if uidvalidity
          uidvalidity = Integer(uidvalidity)
          NumValidator.ensure_nz_number(uidvalidity)
        end
        @uidvalidity = uidvalidity
      end

      # Declares intervals that a later fetch should satisfy.
      #
      #   receipt.expect(uid: 42, section: "BODY[1]", ranges: 0...1000)
      #
      # +ranges+ may be one Range, an Integer, or an Array of either.  A
      # whole-section plan can be declared with <tt>ranges: 0..</tt>.  Call
      # #unexpect to remove a plan without deleting recorded coverage.
      def expect(uid:, section:, ranges:, uidvalidity: nil)
        epoch = epoch_for(uidvalidity)
        self.uidvalidity = epoch if uidvalidity
        entry = entry_for(epoch, Integer(uid), normalize_section(section))
        Array(ranges).each do |range|
          case range
          when Range
            if range.end.nil? || range.end.infinite?
              entry[:whole] = true
              entry[:requested].add_interval(0, Float::INFINITY)
              break
            end
            entry[:requested].add range
          when Integer
            entry[:requested].add range...range + 1
          else
            raise TypeError, "expected Range, got #{range.class}"
          end
        end
        self
      end
      alias plan    expect
      alias request expect

      # Removes the planned requested intervals for one entry.
      def unexpect(uid:, section:, uidvalidity: nil)
        entry = @entries[[epoch_for(uidvalidity), Integer(uid),
                          normalize_section(section)]]
        entry and (entry[:whole] = false; entry[:requested].clear)
        self
      end

      # Records a FetchData or UIDFetchData object.
      #
      # +uidvalidity+ and +uid+ override the receipt's current values.  This is
      # useful for data parsed outside of an IMAP connection.
      def record(fetch_data, uidvalidity: nil, uid: nil)
        epoch = epoch_for(uidvalidity)
        self.uidvalidity = epoch if uidvalidity
        uid ||= fetch_uid(fetch_data)
        return self unless uid
        uid = Integer(uid)
        fetch_data.attr.each do |name, value|
          if (match = BODY_SECTION_RE.match(name))
            base, section, offset_spec = match.captures
            entry_for(epoch, uid, normalize_section("#{base}[#{section}]"))
              .then { record_body _1, value, offset_spec, whole: offset_spec.nil? }
          else
            fields_for(epoch, uid)[name.to_s.upcase] = field_state_for(value)
          end
        end
        self
      end
      alias capture record
      alias observe record
      alias add     record

      # Records the result of a fetch command.  +attr+ is the command's data
      # item argument, used to infer requested intervals.  +uidvalidity+ is the
      # epoch of the selected mailbox.
      def record_response(fetch_data, attr: nil, uidvalidity: nil)
        epoch = epoch_for(uidvalidity)
        uid   = fetch_uid(fetch_data)
        return self unless uid
        uid = Integer(uid)
        self.uidvalidity = epoch if epoch
        infer_requests(epoch, uid, attr) if attr
        record fetch_data, uidvalidity: epoch, uid: uid
      end
      alias record_fetch record_response

      # The Coverage for one entry, or +nil+ when nothing was recorded for it.
      #
      # When +uidvalidity+ is omitted, the current epoch is used.  That is why a
      # receipt kept across a +UIDVALIDITY+ change does not complete the new
      # mailbox's entry.
      def coverage(uid:, section:, uidvalidity: nil)
        epoch = epoch_for(uidvalidity)
        section = normalize_section(section)
        entry = @entries[[epoch, Integer(uid), section]]
        entry and Coverage.new(uidvalidity: epoch, uid: Integer(uid),
                               section: section, entry: entry)
      end
      alias for   coverage
      alias entry coverage

      # The coverage objects for a single message in the current epoch.
      def sections(uid:, uidvalidity: nil)
        coverages(uidvalidity: uidvalidity).select { _1.uid == Integer(uid) }
      end

      # Whether every planned interval for one entry is covered.
      def complete?(uid:, section:, uidvalidity: nil)
        coverage(uid: uid, section: section, uidvalidity: uidvalidity)
          &.complete? || false
      end

      # The intervals still needed for one entry.
      def missing(uid:, section:, uidvalidity: nil)
        coverage(uid: uid, section: section, uidvalidity: uidvalidity)
          &.missing || []
      end
      alias gaps missing

      # The received intervals for one entry.  Returns an empty array when
      # nothing has been recorded.
      def ranges(uid:, section:, uidvalidity: nil)
        coverage(uid: uid, section: section, uidvalidity: uidvalidity)
          &.ranges || []
      end

      # The number of distinct literal bytes received for one entry.
      def bytes(uid:, section:, uidvalidity: nil)
        coverage(uid: uid, section: section, uidvalidity: uidvalidity)
          &.bytes || 0
      end

      # The completion status for one entry: +:complete+, +:partial+, or
      # +:pending+.  Returns +nil+ when nothing was planned or recorded.
      def status(uid:, section:, uidvalidity: nil)
        coverage(uid: uid, section: section, uidvalidity: uidvalidity)&.status
      end

      # All body-section entries in the current epoch (or in +uidvalidity+).
      def coverages(uidvalidity: nil)
        epoch = epoch_for(uidvalidity)
        @entries
          .select { |(entry_epoch, _uid, _section), _| entry_epoch == epoch }
          .map { |(entry_epoch, uid, section), entry|
            Coverage.new(uidvalidity: entry_epoch, uid: uid,
                         section: section, entry: entry)
          }
      end

      # All entries for the current epoch.  The result contains only the
      # mailbox epoch, message UIDs, section names, interval ranges, byte
      # counts, and field delivery states.  It never contains content.
      def to_h
        epoch = epoch_for(nil)
        {
          uidvalidity: epoch,
          sections: coverages.map { |coverage|
            [coverage.uid, coverage.section, coverage.to_h]
          },
          fields: @fields
            .select { |(field_epoch, _uid), _| field_epoch == epoch }
            .to_h { |(_field_epoch, uid), states| [uid, states.dup] },
        }
      end

      def inspect
        "#<#{self.class} uidvalidity=#{uidvalidity.inspect} " \
          "entries=#{coverages.size}>"
      end
      alias to_s inspect

      # The delivery state for a non-body field.  No field value is returned.
      def field_status(uid:, field:, uidvalidity: nil)
        entry = @fields[[epoch_for(uidvalidity), Integer(uid)]]
        entry && entry[field.to_s.upcase]
      end

      # The delivery state hash for non-body fields.  No values are stored.
      def fields(uid:, uidvalidity: nil)
        (@fields[[epoch_for(uidvalidity), Integer(uid)]]&.dup || {}).freeze
      end

      private

      def epoch_for(uidvalidity)
        return @uidvalidity if uidvalidity.nil?
        uidvalidity = Integer(uidvalidity)
        NumValidator.ensure_nz_number(uidvalidity)
        uidvalidity
      end

      def fetch_uid(fetch_data)
        return fetch_data.uid if fetch_data.respond_to?(:uid)
        fetch_data.attr["UID"]
      end

      def fields_for(epoch, uid)
        @fields[[epoch, uid]] ||= {}
      end

      def entry_for(epoch, uid, section)
        @entries[[epoch, uid, section]] ||= {
          whole:          false,
          whole_received: false,
          received:       RangeSet.new,
          requested:      RangeSet.new,
          fields:         {},
        }
      end

      def normalize_section(section)
        case section
        when Integer then "BODY[#{section}]"
        when Array   then "BODY[#{section.join "."}]"
        when String
          section = section.strip.upcase
          if (match = BODY_SECTION_RE.match(section))
            base, spec, offset = match.captures
            section = "#{base}[#{spec}]"
            section << "<#{offset}>" if offset
          end
          section
        else section.to_s.strip.upcase
        end
      end

      def record_body(entry, value, offset_spec, whole:)
        case value
        when String
          bytes = value.bytesize
          if bytes.zero?
            entry[:fields][:literal] = :empty
            return
          end
          entry[:fields][:literal] = :received
          if whole
            entry[:whole] = true
            entry[:whole_received] = true
            entry[:requested].add_interval(0, Float::INFINITY)
            entry[:received].add_interval(0, bytes)
          else
            offset, length = offset_spec.split(".", 2)
            offset = Integer(offset)
            entry[:received].add_interval(offset, offset + bytes)
            if length
              entry[:requested].add_interval(offset, offset + Integer(length))
            end
          end
        when nil
          entry[:fields][:literal] = :nil
        else
          entry[:fields][:literal] = :unsupported
        end
      end

      def field_state_for(value)
        case value
        when nil    then :nil
        when String then value.empty? ? :empty : :received
        when Array  then value.empty? ? :empty : :received
        else             :received
        end
      end

      def infer_requests(epoch, uid, attr)
        each_attr_string(attr) do |name|
          match = BODY_SECTION_RE.match(name)
          if match
            base, section, offset_spec = match.captures
            entry = entry_for(epoch, uid, normalize_section("#{base}[#{section}]"))
            if offset_spec.nil?
              entry[:whole] = true
              entry[:requested].add_interval(0, Float::INFINITY)
            else
              offset, length = offset_spec.split(".", 2)
              offset = Integer(offset)
              finish = length ? offset + Integer(length) : Float::INFINITY
              entry[:requested].add_interval(offset, finish)
            end
          else
            fields_for(epoch, uid)[name.to_s.upcase] ||= :missing
          end
        end
      end

      def each_attr_string(attr, &block)
        case attr
        when String then yield attr
        when Array  then attr.each { each_attr_string _1, &block }
        when Net::IMAP::RawData, Net::IMAP::CommandData
          each_attr_string attr.data, &block
        else
          each_attr_string attr.data, &block if attr.respond_to?(:data)
        end
      end
    end

  end
end
