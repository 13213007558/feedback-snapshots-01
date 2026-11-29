# frozen_string_literal: true

require "hanami/utils/blank"

module Hanami
  class Action
    module Cache
      # ETag value object
      #
      # @since 0.3.0
      # @api private
      class ETag
        # @since 0.3.0
        # @api private
        attr_reader :value

        # @since 0.3.0
        # @api private
        def initialize(env, value, variant: nil)
          @env = env
          @base_value = value
          @variant = variant
          @value = scoped_value(value, variant)
        end

        # @since 0.3.0
        # @api private
        def fresh?
          reason == :hit
        end

        # Explains the outcome of the If-None-Match evaluation.
        #
        # The reason is used for the response diagnostic header so operators can
        # distinguish a genuine hit from a stale or differently scoped validator.
        #
        # @since 3.1.0
        # @api private
        def reason
          none_match = @env[Action::IF_NONE_MATCH]
          return :unconditional if Hanami::Utils::Blank.blank?(none_match)
          return :unsupported if Hanami::Utils::Blank.blank?(@value)
          return :hit if wildcard?(none_match)
          return :hit if candidates(none_match).any? { |candidate| equal?(candidate, @value) }
          return :variant_changed if variant_scoped_request?(none_match)

          :mismatch
        end

        # @since 0.3.0
        # @api private
        def header
          {Action::ETAG => @value} if @value
        end

        private

        # Entity tags may be weak (W/"..."), quoted, or sent unquoted by older
        # clients. Compare the opaque parts using the weak comparison function,
        # which is what If-None-Match requires.
        def candidates(raw)
          raw.scan(/(?:W\/)?"[^"]*"|[^,\s]+/)
        end

        def wildcard?(raw)
          raw.strip == "*"
        end

        def equal?(left, right)
          normalize(left) == normalize(right)
        end

        def normalize(tag)
          tag = tag.to_s.strip
          tag = tag.sub(/\AW\//i, "")
          tag = tag[1..-2] if tag.length >= 2 && tag.start_with?('"') && tag.end_with?('"')
          tag
        end

        # An older representation or an unscoped validator still refers to the
        # same resource version. Report that distinctly from a generic mismatch.
        def variant_scoped_request?(raw)
          return false if Hanami::Utils::Blank.blank?(@variant) || Hanami::Utils::Blank.blank?(@base_value)

          base = normalize(@base_value)
          candidates(raw).any? do |candidate|
            normalized = normalize(candidate)
            normalized == base || normalized.start_with?("#{base}.")
          end
        end

        def scoped_value(value, variant)
          return value if Hanami::Utils::Blank.blank?(value) || Hanami::Utils::Blank.blank?(variant)

          suffix = ".#{variant}"
          case value.to_s
          when /\AW\/"(.*)"\z/i then %(W/"#{Regexp.last_match(1)}#{suffix}")
          when /\A"(.*)"\z/ then %("#{Regexp.last_match(1)}#{suffix}")
          else "#{value}#{suffix}"
          end
        end
      end

      # LastModified value object
      #
      # @since 0.3.0
      # @api private
      class LastModified
        # @since 0.3.0
        # @api private
        def initialize(env, value)
          @env, @value = env, value
        end

        # @since 0.3.0
        # @api private
        def fresh?
          reason == :hit
        end

        # @since 3.1.0
        # @api private
        def reason
          return :unconditional if Hanami::Utils::Blank.blank?(modified_since)
          return :unsupported if Hanami::Utils::Blank.blank?(@value)

          Time.httpdate(modified_since).to_i >= @value.to_time.to_i ? :hit : :mismatch
        rescue ArgumentError
          :invalid
        end

        # @since 0.3.0
        # @api private
        def header
          {Action::LAST_MODIFIED => @value.httpdate} if @value.respond_to?(:httpdate)
        end

        private

        # @since 0.3.0
        # @api private
        def modified_since
          @env[Action::IF_MODIFIED_SINCE]
        end
      end

      # Class responsible to determine if a given request is fresh
      # based on IF_NONE_MATCH and IF_MODIFIED_SINCE headers
      #
      # If-None-Match takes precedence over If-Modified-Since, as required by
      # RFC 9110. This keeps a validator for an older representation from being
      # satisfied by an unrelated timestamp match.
      #
      # @since 0.3.0
      # @api private
      class ConditionalGet
        # @since 0.3.0
        # @api private
        def initialize(env, options)
          @env = env
          @etag = ETag.new(env, options[:etag], variant: options[:variant])
          @last_modified = LastModified.new(env, options[:last_modified])
          @vary = Array(options[:vary]).map(&:to_s).reject(&:empty?).uniq
        end

        # @since 0.3.0
        # @api private
        def fresh?
          return false unless reason == :hit

          yield
          true
        end

        # @since 3.1.0
        # @api private
        def reason
          if Hanami::Utils::Blank.blank?(@env[Action::IF_NONE_MATCH])
            @last_modified.reason
          else
            @etag.reason
          end
        end

        # @since 0.3.0
        # @api private
        def headers
          headers = [@etag.header, @last_modified.header].compact.reduce({}, :merge)
          headers[Action::VARY] = @vary.join(", ") if @vary.any?
          headers
        end
      end
    end
  end
end
