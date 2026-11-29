# frozen_string_literal: true
require "secure_headers/headers/clear_site_data"
require "secure_headers/headers/cookie"

module SecureHeaders
  # Restricted, read-only diagnostics for support tooling.
  #
  # Reports are built from configuration and response metadata only. Cookie
  # values are never read into a report: cookies are represented by name plus
  # the Secure/HttpOnly/SameSite attributes that apply to them.
  module Diagnostics
    ENV_KEY = "secure_headers_diagnostics".freeze

    # Public: build and memoize a diagnostics recorder for a request.
    #
    # Returns a Recorder.
    def self.recorder_for(request)
      request.env[ENV_KEY] = Recorder.new(request)
    end

    # Public: the diagnostics report captured for a request, if a response was
    # recorded. Diagnostics are best effort and never raise into the response.
    #
    # Returns a Hash or nil.
    def self.for(request)
      report = request.env[ENV_KEY]
      report.is_a?(Hash) ? report : nil
    end

    # Public: the clear-site-data part of a report, on its own.
    #
    # request          - a Rack::Request
    # response_headers - the headers actually written, or nil when response
    #                    generation failed before headers were produced
    #
    # Returns a Hash.
    def self.clear_site_data(request, response_headers: nil)
      build_clear_site_data_report(prepared_clear_site_data(request), response_headers)
    end

    # Public: the cookie part of a report, on its own.
    #
    # raw_cookies   - the Set-Cookie values as returned by the application. The
    #                 values are read only to derive names and attribute sets;
    #                 they are not retained in the result.
    # cookie_config - the cookie configuration that applies to this request
    # delivered     - whether the response carrying these cookies was delivered.
    #                 When false, configured attributes are reported as
    #                 prepared but not written.
    #
    # Returns a Hash.
    def self.cookies(raw_cookies, cookie_config, delivered: true)
      cookie_entries = cookie_strings(raw_cookies).each_with_object([]) do |raw, entries|
        entry = cookie_entry(raw, cookie_config, delivered)
        entries << entry if entry
      end
      {
        "delivered" => delivered,
        "count" => cookie_entries.length,
        "cookies" => cookie_entries,
        "summary" => summarize_cookies(cookie_entries),
      }
    end

    # Public: compare two header sets without exposing cookie values.
    #
    # Useful for a normal logout response and a response that failed while
    # being generated (pass nil or an empty Hash for the latter).
    #
    # Returns a Hash describing clear-site-data that is newly written or
    # missing, plus per-cookie protection attribute differences.
    def self.compare_headers(normal_headers, failed_headers)
      normal = normalize_headers(normal_headers)
      failed = normalize_headers(failed_headers)

      normal_types = clear_site_data_types(header_value(normal, ClearSiteData::HEADER_NAME))
      failed_types = clear_site_data_types(header_value(failed, ClearSiteData::HEADER_NAME))

      {
        "clear_site_data" => {
          "normal" => normal_types,
          "failed" => failed_types,
          "only_in_normal" => normal_types - failed_types,
          "only_in_failed" => failed_types - normal_types,
        },
        "cookies" => compare_cookie_headers(
          header_value(normal, "Set-Cookie"),
          header_value(failed, "Set-Cookie")
        ),
      }
    end

    # Public: the configured clear-site-data scope for a request, whether or
    # not a response was produced.
    #
    # Returns a Hash with "configured_types".
    def self.prepared_clear_site_data(request)
      config = SecureHeaders.config_for(request, true)
      _name, value = ClearSiteData.make_header(config.clear_site_data)
      { "configured_types" => clear_site_data_types(value) }
    end

    # Internal: build a clear-site-data report from a prepared scope and the
    # headers that were actually written. Public so a recorder can reuse it.
    def self.build_clear_site_data_report(prepared, response_headers)
      configured_types = prepared.fetch("configured_types", [])
      written_types = clear_site_data_types(header_value(response_headers, ClearSiteData::HEADER_NAME))

      revoked_types = configured_types & written_types
      prepared_not_written_types = configured_types - written_types
      unexpected_types = written_types - configured_types

      {
        "configured_types" => configured_types,
        "written_types" => written_types,
        "revoked_types" => revoked_types,
        "prepared_not_written_types" => prepared_not_written_types,
        "unexpected_types" => unexpected_types,
        "status" => clear_site_data_status(
          configured_types,
          written_types,
          revoked_types,
          prepared_not_written_types,
          unexpected_types
        ),
      }
    end

    def self.clear_site_data_status(configured, written, revoked, prepared_not_written, unexpected)
      if written.empty?
        configured.empty? ? "not_configured" : "prepared_not_written"
      elsif prepared_not_written.empty? && unexpected.empty? && !revoked.empty?
        "revoked"
      elsif !revoked.empty?
        "partially_revoked"
      elsif !unexpected.empty?
        "unexpected_only"
      else
        "prepared_not_written"
      end
    end

    def self.clear_site_data_types(value)
      return [] if value.nil?

      value = value.join(", ") if value.is_a?(Array)
      types = value.scan(/"([^"]*)"/).flatten
      types = value.split(",").map(&:strip).map { |type| type.delete('"') } if types.empty?
      types.map(&:strip).reject(&:empty?).uniq
    end

    def self.cookie_entry(raw_cookie, cookie_config, delivered = true)
      return if raw_cookie.nil? || raw_cookie.empty?

      cookie = Cookie.new(raw_cookie, cookie_config)
      configured = cookie.configured_attributes
      existing = cookie.existing_protection_attributes
      applied = cookie.applied_attributes
      preexisting = cookie.preexisting_attributes
      conflicts = cookie_attribute_conflicts(configured, existing)

      {
        "name" => cookie.name,
        "configured" => configured,
        "existing" => existing,
        "applied" => delivered ? applied : {},
        "prepared_not_written" => delivered ? {} : applied,
        "preexisting" => preexisting,
        "conflicts" => conflicts,
        "status" => cookie_status(configured, applied, preexisting, delivered),
      }
    end

    # Internal: attributes where the raw cookie already carries a value that
    # SecureHeaders will not replace and that is weaker than configured. For
    # Secure/HttpOnly any existing value counts as protection. For SameSite the
    # strength is compared, because an app cookie set to SameSite=None stays
    # None even when the policy asks for Lax.
    #
    # Returns a Hash of attribute name => {"configured" => ..., "existing" => ...}.
    def self.cookie_attribute_conflicts(configured, existing)
      configured.each_with_object({}) do |(attribute, desired), conflicts|
        next unless existing.key?(attribute)

        current = existing[attribute]
        next if attribute != "samesite"
        next if samesite_strength(current) && samesite_strength(current) >= samesite_strength(desired)

        conflicts[attribute] = { "configured" => desired, "existing" => current }
      end
    end

    def self.samesite_strength(value)
      { "none" => 0, "lax" => 1, "strict" => 2 }[value.to_s.downcase]
    end

    def self.cookie_status(configured, applied, preexisting, delivered = true)
      return "not_configured" if configured.empty?
      return "prepared_not_written" unless delivered
      return "already_present" if applied.empty?
      return "mixed" unless preexisting.empty?

      "added"
    end

    def self.summarize_cookies(entries)
      counts = Hash.new(0)
      entries.each { |entry| counts[entry["status"]] += 1 }
      {
        "added" => counts["added"],
        "mixed" => counts["mixed"],
        "already_present" => counts["already_present"],
        "prepared_not_written" => counts["prepared_not_written"],
        "not_configured" => counts["not_configured"],
      }
    end

    def self.compare_cookie_headers(normal_value, failed_value)
      normal = cookie_protection_by_name(normal_value)
      failed = cookie_protection_by_name(failed_value)
      names = (normal.keys + failed.keys).uniq.sort

      names.each_with_object([]) do |name, differences|
        normal_attributes = normal.fetch(name, [])
        failed_attributes = failed.fetch(name, [])
        next if normal_attributes == failed_attributes

        differences << {
          "name" => name,
          "normal" => normal_attributes,
          "failed" => failed_attributes,
          "only_in_normal" => normal_attributes - failed_attributes,
          "only_in_failed" => failed_attributes - normal_attributes,
        }
      end
    end

    def self.cookie_protection_by_name(set_cookie_value)
      cookie_strings(set_cookie_value).each_with_object({}) do |raw, result|
        cookie = Cookie.new(raw, nil)
        result[cookie.name] = cookie.existing_protection_attributes.keys.sort
      end
    end

    def self.cookie_strings(set_cookie_value)
      return [] if set_cookie_value.nil?

      values = set_cookie_value.is_a?(Array) ? set_cookie_value : set_cookie_value.split("\n")
      values.map(&:to_s).reject(&:empty?)
    end

    def self.normalize_headers(headers)
      return {} if headers.nil?

      headers.respond_to?(:to_h) ? headers.to_h : headers
    end

    def self.header_value(headers, name)
      headers = normalize_headers(headers)
      direct = headers[name] || headers[name.downcase]
      return direct unless direct.nil?

      key = headers.keys.find { |header| header.to_s.casecmp?(name) }
      key ? headers[key] : nil
    end

    private_class_method :clear_site_data_status, :clear_site_data_types,
      :cookie_entry, :cookie_status, :cookie_attribute_conflicts,
      :samesite_strength, :summarize_cookies, :compare_cookie_headers,
      :cookie_protection_by_name, :cookie_strings, :normalize_headers,
      :header_value

    # Captures a request's diagnostics at the point the response is known. The
    # recorder keeps only names and protection attributes, never cookie values.
    class Recorder
      def initialize(request)
        @request = request
      end

      # Public: record a completed response.
      #
      # headers       - the final response headers
      # raw_cookies   - Set-Cookie values before SecureHeaders changed them
      # cookie_config - the cookie config applied to this request
      #
      # Returns the report Hash, or nil if diagnostics could not be built.
      def completed!(headers, raw_cookies, cookie_config)
        record(headers) do |report|
          report["response"] = { "completed" => true, "error_class" => nil }
          report["cookies"] = Diagnostics.cookies(raw_cookies, cookie_config)
        end
      end

      # Public: record a response that failed while being generated. A failed
      # response is never delivered, so nothing counts as written even if
      # partial headers exist. The cookie config that would have applied is
      # recorded as prepared, not applied.
      #
      # raw_cookies   - Set-Cookie values the application produced, if any
      # cookie_config - the cookie config that would have applied
      # error         - the exception that stopped response generation
      #
      # Returns the report Hash, or nil if diagnostics could not be built.
      def failed!(raw_cookies = nil, cookie_config = nil, error = nil)
        record(nil) do |report|
          report["response"] = { "completed" => false, "error_class" => error&.class&.name }
          report["cookies"] = Diagnostics.cookies(raw_cookies, cookie_config, delivered: false)
        end
      end

      private

      def record(headers)
        prepared = Diagnostics.prepared_clear_site_data(@request)
        report = base_report
        report["clear_site_data"] = Diagnostics.build_clear_site_data_report(prepared, headers)
        yield report
        @request.env[ENV_KEY] = report
      rescue => error
        # Diagnostics must never break the response they observe.
        @request.env[ENV_KEY] = failure_report(error)
        nil
      end

      def base_report
        {
          "request" => {
            "scheme" => @request.scheme,
            "path" => @request.path,
          },
        }
      end

      def failure_report(error)
        {
          "request" => base_report["request"],
          "diagnostics_error" => error.class.name,
        }
      end
    end
  end
end
