module BlindIndex
  module Rotation
    # Structured-ish event logger that only ever carries safe fields.
    #
    # Callers pass ids, generation numbers and key references; the logger also
    # scrubs any 64-hex key material and caller-registered plaintext values as
    # a defense in depth. It never logs index bytes or field values.
    class SafeLogger
      HEX_KEY_PATTERN = /[0-9a-f]{64}/i
      SAFE_EVENT_KEYS = %i[
        batch batch_id field table attribute generation key_ref algorithm
        channel id record_id revision expected_revision actual_revision
        records read written stale reread retried rounds round hits verified_hits
        from to reason outcome window expires_at count status source
      ].freeze

      attr_reader :lines

      def initialize(io = $stdout, redact_values: [])
        @io = io
        @redact_values = Array(redact_values).compact.map(&:to_s).reject(&:empty?)
        @lines = []
        @mutex = Mutex.new
      end

      def event(type, **fields)
        line = format_line(type, fields)
        line = scrub(line)

        @mutex.synchronize do
          @lines << line
          @io.puts(line) if @io
        end
        line
      end

      def scrub(text)
        result = text.to_s.gsub(HEX_KEY_PATTERN, "[REDACTED_KEY]")
        @redact_values.each do |value|
          result = result.gsub(Regexp.new(Regexp.escape(value)), "[REDACTED_FIELD]")
        end
        result
      end

      def to_a
        @mutex.synchronize { @lines.dup }
      end

      private

      def format_line(type, fields)
        parts = ["[blind_index.rotation] #{type}"]
        fields.each do |key, value|
          next if value.nil?
          unless SAFE_EVENT_KEYS.include?(key.to_sym)
            raise ArgumentError, "Refusing to log unsupported field: #{key}"
          end
          parts << "#{key}=#{format_value(value)}"
        end
        parts.join(" ")
      end

      def format_value(value)
        case value
        when Hash
          value.map { |k, v| "#{k}:#{format_value(v)}" }.join(",")
        when Array
          value.map { |v| format_value(v) }.join(",")
        else
          value.to_s
        end
      end
    end

    # No-op logger for callers that do not want observability output.
    class NullLogger
      def event(*)
        nil
      end

      def scrub(text)
        text
      end

      def lines
        []
      end
    end
  end
end
