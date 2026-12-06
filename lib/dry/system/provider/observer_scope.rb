# frozen_string_literal: true

module Dry
  module System
    class Provider
      # Tracks the observer in effect for a provider lifecycle call, including nested
      # providers started as dependencies.
      #
      # Scopes are keyed by provider registrar so that unrelated containers evaluated
      # during a provider step do not inherit another caller's observer.
      #
      # @api private
      class ObserverScope
        THREAD_KEY = :dry_system_provider_observer_scopes

        class << self
          # Runs the block with the given observer in effect for the registrar.
          #
          # A `nil` observer is a no-op, leaving any outer scope untouched.
          #
          # @api private
          def with(registrar, observer, &block)
            validate!(observer)
            return yield if observer.nil?

            scopes << [registrar, observer]

            begin
              yield
            ensure
              scopes.pop
            end
          end

          # @api private
          def validate!(observer)
            return if observer.nil? || observer.respond_to?(:call) || observer.respond_to?(:update)

            raise ArgumentError,
              "Provider observer must respond to #call or #update: #{observer.inspect}"
          end

          # Returns the innermost observer for the registrar, if any.
          #
          # @api private
          def current(registrar)
            scopes.reverse_each do |(scope_registrar, observer)|
              return observer if scope_registrar.equal?(registrar)
            end

            nil
          end

          private

          def scopes
            Thread.current[THREAD_KEY] ||= []
          end
        end
      end
    end
  end
end
