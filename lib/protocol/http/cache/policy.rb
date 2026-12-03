# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require_relative "../header/cache_control"

module Protocol
	module HTTP
		module Cache
			# Describes how a response may be stored and reused by a shared cache.
			#
			# The policy keeps two views of the `cache-control` fields:
			#
			# - `values` preserves the raw fields, in the order they were received, including separate fields.
			# - `directives` is the normalized, merged view used for decisions.
			#
			# The response type is one of:
			#
			# - `:shared`: a shared cache may store it and reuse it while fresh.
			# - `:private`: only a private cache or the requesting client may store it.
			# - `:no_store`: no cache may store it.
			# - `:uncacheable`: no explicit shared-cache freshness instruction was supplied.
			#
			# A response with `no-cache` is stored but must be revalidated before every reuse. This is represented by `#always_revalidate?`, independently of the response type.
			class Policy
				# Extract the raw `cache-control` header values from the given headers.
				#
				# Multiple header fields are kept separate here. The parsed directives are merged for policy decisions, but the original fields remain available on the response.
				#
				# @parameter headers [Headers] The response headers.
				# @returns [Policy] The parsed policy.
				def self.from_headers(headers)
					values = headers.fields.select do |key, _value|
						key.downcase == "cache-control"
					end.map do |_key, value|
						value.to_s
					end
					
					self.new(values)
				end
				
				# @parameter values [Array(String)] The raw `cache-control` header values.
				def initialize(values = [])
					@values = Array(values).map(&:to_s)
					
					directives = @values.flat_map do |value|
						Header::CacheControl.parse(value)
					end
					
					@directives = Header::CacheControl.new(directives)
				end
				
				# @attribute [Array(String)] The raw `cache-control` header values.
				attr :values
				
				# @attribute [Header::CacheControl] The merged, normalized directives.
				attr :directives
				
				# @returns [Symbol] The response type for a shared cache.
				def storage
					if no_store?
						:no_store
					elsif private?
						:private
					elsif public? or s_maxage or max_age
						:shared
					else
						:uncacheable
					end
				end
				
				# Whether a shared cache may store this response.
				def shared?
					storage == :shared
				end
				
				# Whether this response may be stored at all.
				def storable?
					storage != :no_store && storage != :uncacheable
				end
				
				# Whether the response must be revalidated before every reuse.
				def always_revalidate?
					no_cache?
				end
				
				# The freshness lifetime, in seconds, for a shared cache.
				#
				# `s-maxage` takes precedence over `max-age`, as required for shared caches.
				#
				# @returns [Integer | Nil] The lifetime, or `nil` if no explicit lifetime is specified.
				def freshness_lifetime
					s_maxage || max_age
				end
				
				# Whether the response is still fresh at the given age.
				#
				# @parameter age [Numeric] The current age in seconds.
				# @returns [Boolean] Whether the response can be reused without revalidation.
				def fresh?(age)
					return false if always_revalidate?
					
					if lifetime = freshness_lifetime
						return age < lifetime
					end
					
					return false
				end
				
				# The reason a cached response cannot be reused without revalidation.
				#
				# @returns [Symbol] A stable, machine-readable reason.
				def revalidation_reason
					if no_cache?
						:no_cache
					elsif (lifetime = freshness_lifetime) && lifetime == 0
						:zero_freshness
					else
						:stale
					end
				end
				
				# Whether the given directive is present.
				#
				# @parameter name [String] The directive name.
				def include?(name)
					@directives.include?(name)
				end
				
				# @returns [Boolean] Whether `private` is present.
				def private?
					@directives.private?
				end
				
				# @returns [Boolean] Whether `public` is present.
				def public?
					@directives.public?
				end
				
				# @returns [Boolean] Whether `no-store` is present.
				def no_store?
					@directives.no_store?
				end
				
				# @returns [Boolean] Whether `no-cache` is present.
				def no_cache?
					@directives.no_cache?
				end
				
				# @returns [Boolean] Whether `must-revalidate` is present.
				def must_revalidate?
					@directives.must_revalidate?
				end
				
				# @returns [Boolean] Whether `proxy-revalidate` is present.
				def proxy_revalidate?
					@directives.proxy_revalidate?
				end
				
				# @returns [Integer | Nil] The `s-maxage` value.
				def s_maxage
					@directives.s_maxage
				end
				
				# @returns [Integer | Nil] The `max-age` value.
				def max_age
					@directives.max_age
				end
				
				# The name part of a cache directive.
				#
				# @parameter directive [String] A directive such as `max-age=60`.
				# @returns [String] The lower-case directive name.
				def self.directive_name(directive)
					directive.to_s.split("=", 2).first.downcase.strip
				end
				
				# Inspect the policy.
				def inspect
					"#<#{self.class} #{storage} #{@directives.inspect}>"
				end
			end
		end
	end
end
