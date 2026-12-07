require 'time'

module Net
  class SCP
    # Raised when a time rule cannot be honored because the caller's approval
    # scope is incomplete or inconsistent.
    #
    # This is a subclass of Net::SCP::Error, so existing
    # `rescue Net::SCP::Error` handlers still catch it, while callers that need
    # to distinguish an incomplete time approval from a transport or protocol
    # failure can rescue this class and read the stable machine-readable
    # +code+ (for example +:incomplete_scope+ or +:missing_declared_times+).
    class TimePolicyError < Error
      # Stable symbol identifying what is missing or wrong.
      attr_reader :code

      # Direction(s) or fields the approval did not cover.
      attr_reader :missing

      def initialize(message = "time rule approval scope is incomplete",
                     code: :incomplete_scope, missing: [])
        super(message)
        @code = code.to_sym
        @missing = Array(missing)
      end
    end

    # A normalized time rule for one transfer direction.
    #
    # +mode+ is one of:
    #
    # * +:none+      -- no T record is emitted on upload; T records received
    #                    on download are parsed and acknowledged but never
    #                    written to the final file.
    # * +:preserve+  -- upload announces the source file's own mtime/atime;
    #                    download applies the T record received from the peer.
    # * +:fixed+     -- the caller declares the exact (mtime, atime) pair that
    #                    is announced on upload or written to the downloaded
    #                    file, regardless of the real source/peer times.
    class TimeRule
      NONE     = :none
      PRESERVE = :preserve
      FIXED    = :fixed

      attr_reader :mode, :mtime, :atime

      def initialize(mode, mtime = nil, atime = nil)
        @mode = mode.to_sym
        return unless @mode == FIXED

        @mtime = coerce_time(mtime)
        @atime = coerce_time(atime || mtime)
        if @mtime.nil? || @atime.nil?
          raise TimePolicyError.new(
            "a declared time rule needs both mtime and atime",
            code: :missing_declared_times, missing: %i[mtime atime])
        end
      end

      def none?;     @mode == NONE;     end
      def preserve?; @mode == PRESERVE; end
      def fixed?;    @mode == FIXED;    end

      # Upload side: whether the state machine writes a T directive.
      def emit_times?
        preserve? || fixed?
      end

      # Download side: whether the remote scp command is asked for -p so the
      # sending peer announces its ordinary times with a T directive.
      def request_remote_times?
        preserve?
      end

      # Download side: whether a T record received from the peer may be written
      # to the final file.
      def apply_received_times?
        preserve?
      end

      # Download side: whether the caller-declared pair is written after the
      # file has been received.
      def apply_declared_times?
        fixed?
      end

      # Download side: whether this rule stamps a filesystem destination at
      # all (as opposed to leaving creation times untouched).
      def stamps_download_file?
        apply_received_times? || apply_declared_times?
      end

      # Returns the [mtime, atime] pair to put on the wire for an upload item.
      # +stat+ is the item's File::Stat (or a test double with +mtime+/+atime+).
      def announced_times(stat = nil)
        case @mode
        when FIXED
          [@mtime, @atime]
        when PRESERVE
          unless stat.respond_to?(:mtime) && stat.respond_to?(:atime)
            raise TimePolicyError.new(
              ":preserve time rule requires a source file stat with mtime and atime",
              code: :source_times_unavailable, missing: [:stat])
          end
          [stat.mtime, stat.atime]
        else
          nil
        end
      end

      # Builds the exact SCP T directive line for one upload item.
      def wire_directive(stat = nil)
        mtime, atime = announced_times(stat)
        "T%d %d %d %d\n" % [mtime.to_i, mtime.usec, atime.to_i, atime.usec]
      end

      def to_h
        { mode: @mode, mtime: @mtime, atime: @atime }
      end

      private

      def coerce_time(value)
        return nil if value.nil?
        return value if value.is_a?(Time)
        if value.respond_to?(:to_time)
          converted = value.to_time
          return converted if converted.is_a?(Time)
        end
        if value.is_a?(Numeric)
          return Time.at(value)
        end
        raise TimePolicyError.new(
          "unsupported declared time value: #{value.inspect}",
          code: :invalid_time_rule, missing: [:times])
      end
    end

    # Normalizes the many accepted rule spec forms into a TimeRule and resolves
    # the effective rule for a transfer direction from the option hash passed to
    # Net::SCP#upload or Net::SCP#download.
    #
    # A rule spec may be:
    #
    # * +nil+, +false+, +:none+, +:ignore+, +:discard+, +:omit+ -- no times.
    # * +true+, +:preserve+, +:source+ (upload), +:remote+ (download) -- use
    #   the file's own / the peer's times.
    # * a +Time+ -- a fixed pair with mtime == atime.
    # * +[mtime, atime]+ -- each entry a Time or an integer epoch; a four
    #   element +[msec, musec, asec, ausec]+ T-order array is also accepted.
    # * +{ :mtime => t, :atime => t }+ (also +:modified+/+:accessed+, string
    #   keys, or +{ :times => [m, a] }+).
    # * +:fixed+/+:declared+/+:disclosed+ together with the times supplied in a
    #   Hash form -- the bare symbol alone is an incomplete approval.
    # * a Net::SCP::TimeRule itself.
    module TimeRules
      NONE_SPECS = [
        nil, false, :none, :off, :ignore, :ignored, :discard, :drop,
        :omit, :omitted, :no, :never, :do_not_preserve
      ].freeze

      PRESERVE_SPECS = [
        true, :preserve, :preserved, :source, :actual, :own, :keep,
        :retain, :share_source, :remote, :received, :apply, :trust,
        :honor_remote
      ].freeze

      FIXED_SPECS = [
        :fixed, :declared, :disclosed, :disclose, :declaration,
        :explicit, :custom, :assigned, :approved, :approved_times
      ].freeze

      SYMBOL_MODE = {}.tap do |map|
        NONE_SPECS.each { |spec| map[spec] = TimeRule::NONE if spec.is_a?(Symbol) }
        PRESERVE_SPECS.each { |spec| map[spec] = TimeRule::PRESERVE if spec.is_a?(Symbol) }
        FIXED_SPECS.each { |spec| map[spec] = TimeRule::FIXED }
      end.freeze

      module_function

      # Normalizes a single rule spec. Raises TimePolicyError for a declared
      # rule that does not carry its times or for an unknown spec.
      def normalize(spec)
        return TimeRule.new(TimeRule::NONE) if NONE_SPECS.include?(spec)
        return TimeRule.new(TimeRule::PRESERVE) if PRESERVE_SPECS.include?(spec)
        return spec if spec.is_a?(TimeRule)
        return TimeRule.new(TimeRule::FIXED, spec, spec) if spec.is_a?(Time)
        return normalize_array(spec) if spec.is_a?(Array)
        return normalize_hash(spec) if spec.is_a?(Hash)
        return normalize_symbol(spec) if spec.is_a?(Symbol)
        raise TimePolicyError.new("unrecognized time rule: #{spec.inspect}",
                                  code: :invalid_time_rule, missing: [:time_rule])
      end

      def normalize_symbol(spec)
        mode = SYMBOL_MODE[spec]
        raise TimePolicyError.new("unrecognized time rule: #{spec.inspect}",
                                  code: :invalid_time_rule, missing: [:time_rule]) unless mode

        # A bare :fixed/:declared symbol names the mode but supplies no times,
        # which is exactly an incomplete approval scope.
        TimeRule.new(mode)
      end

      def normalize_array(array)
        case array.length
        when 0
          raise TimePolicyError.new("declared time rule array is empty",
                                    code: :missing_declared_times, missing: %i[mtime atime])
        when 1
          value = array.first
          return TimeRule.new(TimeRule::FIXED, value, value)
        when 2
          return TimeRule.new(TimeRule::FIXED, array[0], array[1])
        when 4
          mtime = Time.at(array[0].to_i, array[1].to_i)
          atime = Time.at(array[2].to_i, array[3].to_i)
          return TimeRule.new(TimeRule::FIXED, mtime, atime)
        else
          raise TimePolicyError.new(
            "time rule array must be [mtime, atime] or T-order [m_s, m_us, a_s, a_us]",
            code: :invalid_time_rule, missing: [:time_rule])
        end
      end

      def normalize_hash(hash)
        stringified = {}
        hash.each { |key, value| stringified[key.to_s] = value if key.respond_to?(:to_s) }

        mode_hint = hash[:mode] || hash[:rule] || hash[:policy] ||
                    hash[:kind] || hash[:type] ||
                    stringified['mode'] || stringified['rule'] ||
                    stringified['policy'] || stringified['kind'] || stringified['type']

        mtime = first_time(hash, %i[mtime modified modified_time mtime_sec],
                           stringified, %w[mtime modified modified_time])
        atime = first_time(hash, %i[atime accessed access_time atime_sec],
                           stringified, %w[atime accessed access_time])
        pair = hash[:times] || hash[:pair] || hash[:values] ||
               stringified['times'] || stringified['pair']

        if pair.is_a?(Array)
          rule = normalize_array(pair)
          return rule if rule.fixed?
        end

        if mode_hint
          mode = mode_for_hint(mode_hint)
          case mode
          when TimeRule::NONE then return TimeRule.new(TimeRule::NONE)
          when TimeRule::PRESERVE then return TimeRule.new(TimeRule::PRESERVE)
          when TimeRule::FIXED then return TimeRule.new(TimeRule::FIXED, mtime, atime)
          end
        end

        if mtime || atime
          return TimeRule.new(TimeRule::FIXED, mtime || atime, atime || mtime)
        end

        if hash.key?(:declared) || hash.key?(:fixed) || hash.key?(:disclosed) ||
           stringified.key?('declared') || stringified.key?('fixed') ||
           stringified.key?('disclosed')
          return TimeRule.new(TimeRule::FIXED)
        end

        raise TimePolicyError.new(
          "unrecognized time rule hash: #{hash.inspect}",
          code: :invalid_time_rule, missing: [:time_rule])
      end

      def mode_for_hint(hint)
        return TimeRule::NONE if NONE_SPECS.include?(hint)
        return TimeRule::PRESERVE if PRESERVE_SPECS.include?(hint)
        return TimeRule::FIXED if FIXED_SPECS.include?(hint)
        return SYMBOL_MODE[hint] if hint.is_a?(Symbol)
        nil
      end

      def first_time(hash, symbol_keys, stringified, string_keys)
        symbol_keys.each do |key|
          return hash[key] if hash.key?(key) && !hash[key].nil?
        end
        string_keys.each do |key|
          return stringified[key] if stringified.key?(key) && !stringified[key].nil?
        end
        nil
      end
    end

    # Carries the explicitly declared upload/download time rules for one
    # transfer workflow. A direction left +nil+ means the approval does not
    # scope that direction; resolving it for a transfer raises
    # TimePolicyError with +:incomplete_scope+ instead of silently guessing.
    class TimePolicy
      attr_reader :upload, :download

      def initialize(upload: nil, download: nil)
        @upload   = upload.nil? ? nil : TimeRules.normalize(upload)
        @download = download.nil? ? nil : TimeRules.normalize(download)
      end

      # Returns the declared rule for +direction+ (:upload/:download and common
      # aliases), or nil when this approval does not cover it.
      def rule_for(direction)
        case direction.to_sym
        when :upload, :send, :put, :up
          @upload
        when :download, :receive, :get, :down
          @download
        else
          raise ArgumentError, "unknown SCP transfer direction: #{direction.inspect}"
        end
      end

      def covers?(direction)
        !rule_for(direction).nil?
      end

      # True when every direction this policy declares normalizes to a usable
      # rule (normalization already raises for partial fixed rules).
      def complete?
        [@upload, @download].compact.all? { |rule| rule.is_a?(TimeRule) }
      end

      # Builds a TimePolicy from the options accepted by upload/download.
      def self.from_options(options)
        options = options || {}
        policy_value = options[:time_policy] || options[:time_rules]

        if policy_value.is_a?(TimePolicy)
          return policy_value
        end

        if policy_value.is_a?(Hash)
          return new(
            upload:   fetch_any(policy_value, %i[upload upload_time send put], %w[upload]),
            download: fetch_any(policy_value, %i[download download_time receive get], %w[download]))
        end

        new(
          upload:   fetch_any(options,
            %i[upload_time_rule upload_times upload_time_policy upload_time upload_policy], []),
          download: fetch_any(options,
            %i[download_time_rule download_times download_time_policy download_time download_policy], []))
      end

      # Resolves the effective rule for +direction+ from the transfer options.
      # Never returns nil: when nothing time-related is declared the historical
      # default +:none+ rule is used. An explicitly supplied unified policy
      # that does not cover the requested direction is an incomplete approval
      # and raises TimePolicyError.
      def self.resolve(options, direction)
        from_options(options).effective_rule(direction, options || {})
      end

      def effective_rule(direction, options = {})
        direction = direction.to_sym
        specific_keys =
          case direction
          when :upload then %i[upload_time_rule upload_times upload_time_policy upload_time upload_policy]
          when :download then %i[download_time_rule download_times download_time_policy download_time download_policy]
          else raise ArgumentError, "unknown SCP transfer direction: #{direction.inspect}"
          end

        if (value = fetch_present(options, specific_keys)) != :__absent__
          return TimeRules.normalize(value)
        end

        declared = rule_for(direction)
        return declared if declared

        if options[:preserve]
          return TimeRule.new(TimeRule::PRESERVE)
        end

        if explicit_unified_policy?(options)
          raise TimePolicyError.new(
            "time rule approval scope does not cover #{direction}",
            code: :incomplete_scope, missing: [direction])
        end

        TimeRule.new(TimeRule::NONE)
      end

      private

      def explicit_unified_policy?(options)
        (%i[time_policy time_rules]).any? { |key| options.key?(key) && !options[key].nil? }
      end

      def self.fetch_any(hash, symbol_keys, string_keys)
        symbol_keys.each do |key|
          return hash[key] if hash.key?(key)
        end
        string_keys.each do |key|
          return hash[key.to_s] if hash.key?(key.to_s)
        end
        nil
      end

      # Returns the first present value for +keys+, or the sentinel when none
      # of the keys is present (false/nil are valid rule specs and must win).
      def fetch_present(hash, keys)
        keys.each do |key|
          return hash[key] if hash.is_a?(Hash) && hash.key?(key)
        end
        :__absent__
      end
    end
  end
end
