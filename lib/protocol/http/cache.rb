# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require_relative "cache/policy"
require_relative "cache/entry"
require_relative "cache/store"
require_relative "cache/middleware"

module Protocol
	module HTTP
		# @namespace
		module Cache
			# The default in-memory shared store.
			MemoryStore = Store
		end
	end
end
