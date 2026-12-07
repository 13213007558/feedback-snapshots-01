# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

module Protocol
	module HTTP1
		# A shared diagnostic rule for HTTP/1 header fields.
		#
		# A `Diagnostic` is the single projection policy used by every shared
		# observability outlet of a {Connection}: trace events emitted by the
		# traces provider, exception messages and shared logs. The business
		# read path never applies the rule, so callers keep the original
		# header and trailer values exactly as received.
		#
		# Give the rule a unified `name` for the logical read it describes and
		# list the header field names whose values carry internal information.
		# The same rule instance (or rules with the same name) can be attached
		# to the connections used for a complete read and for an application
		# terminated read, so the shared records correlate to one read under
		# one name while the internal values are projected away.
		class Diagnostic
			# The token substituted for protected field values in shared records.
			DEFAULT_REPLACEMENT = "[REDACTED]"
			
			# The default unified name used when no explicit name is supplied.
			DEFAULT_NAME = "protocol.http1.connection.read"
			
			# A header field line, matching the parser used by {Connection#read_headers}.
			HEADER_LINE = /\A([!#$%&'*+\-\.\^_`|~0-9a-zA-Z]+):[ \t]*(?:([^\0\r\n]+)[ \t]*)?\z/.freeze
			
			class << self
				# The process-wide default rule used by connections created
				# without an explicit `diagnostic:` option. It protects no
				# fields, so projection is the identity.
				def default
					@default ||= new
				end

				# Replace the process-wide default rule.
				def default=(rule)
					@default = rule
				end
			end

			# Initialize a shared diagnostic rule.
			#
			# @parameter name [String] the unified name used to correlate one read across shared records.
			# @parameter fields [Array<String>] header field names whose values are protected, matched case-insensitively.
			# @parameter rename [Hash<String, String>] optional mapping of protected field names to unified shared field names.
			# @parameter replacement [String] the token used in place of protected values.
			def initialize(name: DEFAULT_NAME, fields: [], rename: {}, replacement: DEFAULT_REPLACEMENT)
				@name = name.to_s.freeze
				@replacement = replacement.to_s.freeze
				@fields = Array(fields).map {|field| field.to_s.downcase}.uniq.freeze
				@rename = Hash[rename.map {|from, to| [from.to_s.downcase, to.to_s]}].freeze
				@value_patterns = @fields.map {|field| build_value_pattern(field)}.freeze
			end
			
			# @attribute [String] the unified name for the read in shared records.
			attr_reader :name
			
			# @attribute [String] the replacement token for protected values.
			attr_reader :replacement
			
			# @attribute [Array<String>] the protected field names, lower-cased.
			attr_reader :fields
			
			# Whether the given header field is governed by this rule.
			#
			# @parameter field_name [String] the header field name.
			# @returns [Boolean] true if values of this field must be projected.
			def protected_field?(field_name)
				@fields.include?(field_name.to_s.downcase)
			end
			
			# Project a single field into the shared view.
			#
			# Protected values are replaced with {#replacement}; protected
			# field names are optionally mapped to a unified shared name.
			#
			# @parameter name [String] the original field name.
			# @parameter value [Object] the original field value.
			# @returns [Array(String, Object)] the shared field name and projected value.
			def project_field(name, value)
				key = name.to_s
				
				if protected_field?(key)
					# Without an explicit rename the original field name is kept so
					# the receiving team can see which field was projected; the
					# unified correlation name for the read is {#name}.
					shared_name = @rename[key.downcase] || key
					return [shared_name, @replacement]
				end
				
				return [key, value]
			end
			
			# Project a collection of headers into a plain array of `[name, value]` pairs.
			#
			# Accepts a `Protocol::HTTP::Headers` instance, a `Hash`, or any
			# enumerable of `[name, value]` pairs. The input is never modified.
			#
			# @parameter headers [Object] the headers to project.
			# @returns [Array<Array(String, Object)>] the shareable field pairs.
			def project_headers(headers)
				return [] if headers.nil?
				
				pairs =
					if headers.respond_to?(:fields)
						headers.fields
					elsif headers.is_a?(Hash)
						headers.to_a
					else
						headers.to_a
					end
				
				pairs.map {|name, value| project_field(name, value)}
			end
			
			# Project headers into a hash suitable for trace attributes and logs.
			#
			# @parameter headers [Object] the headers to project.
			# @returns [Hash<String, Object>] the shareable headers.
			def project_hash(headers)
				project_headers(headers).to_h
			end
			
			# Return the shared name for a read operation.
			#
			# Every shared record produced for the same logical read (trace
			# events, error annotations, logs) uses this name so the receiving
			# team can correlate complete and interrupted reads.
			#
			# @returns [String] the unified read name.
			def read_name
				@name
			end
			
			# Redact a header value when its field is protected.
			#
			# @parameter field_name [String] the header field name.
			# @parameter value [Object] the original value.
			# @returns [Object] the replacement token for protected fields, otherwise the original value.
			def redact_value(field_name, value)
				protected_field?(field_name) ? @replacement : value
			end
			
			# Sanitize a raw header field line (`"Name: value"`) embedded in an
			# exception message or log line.
			#
			# Well-formed protected lines have their value replaced directly;
			# malformed lines fall back to {#sanitize} so an internal value can
			# not leak through a parse diagnostic.
			#
			# @parameter line [String] the raw header line.
			# @returns [String] the shareable line.
			def redact_header_line(line)
				return line unless line.is_a?(String)
				
				if match = line.match(HEADER_LINE)
					name = match[1]
					if protected_field?(name)
						return "#{name}: #{@replacement}"
					end
				end
				
				return sanitize(line)
			end
			
			# Remove protected field values from arbitrary diagnostic text.
			#
			# This is the backstop for error diagnostics: even when a raw header
			# line or value was interpolated into an exception message, the
			# shared rule ensures the internal value cannot propagate.
			#
			# @parameter text [String, nil] the diagnostic text.
			# @returns [String, nil] the sanitized text.
			def sanitize(text)
				return text if text.nil?
				
				result = text.to_s
				
				@value_patterns.each do |pattern|
					result = result.gsub(pattern) do
						match = Regexp.last_match
						"#{match[1]}#{match[2]}#{match[3]}#{@replacement}#{match[3]}"
					end
				end
				
				return result
			end
			
			# Build a shareable record descriptor keyed by the unified read name.
			#
			# @parameter extra [Hash] additional record fields.
			# @returns [Hash] a record beginning with the shared `name`.
			def record(**extra)
				{name: @name}.merge(extra)
			end
			
			private
			
			# Match a protected field name followed by a `:` separator or
			# whitespace and a bare or quoted value.
			def build_value_pattern(field)
				/(#{Regexp.escape(field)})([ \t]*:[ \t]*|[ \t]+)("?)([^\s"'\r\n,;]+)/i.freeze
			end
		end
	end
end
