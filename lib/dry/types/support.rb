# frozen_string_literal: true

require "dry/types"
require "json"

module Dry
  module Types
    # Redacted support-ticket tooling.
    #
    # @see Dry::Types::Support::Converter
    module Support
    end
  end
end

require "dry/types/support/ticket"
require "dry/types/support/outcome"
require "dry/types/support/inspector"
require "dry/types/support/converter"
