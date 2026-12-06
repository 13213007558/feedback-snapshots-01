# frozen_string_literal: true

# Optional Failure type contracts at the composition boundary.
#
# This script is the acceptance drill for Dry::Monads::Result's optional
# boundary contract (`Dry::Monads::Result::Contract`).
#
# Two services inherit a common base and register DIFFERENT failure types
# through the existing fixed-type mixin `Dry::Monads::Result(error)`:
#
#   * UserService  -> UserError   (its `find_user` returns a legal
#                    Failure(UserNotFound), built with the typed constructor)
#   * OrderService -> OrderError  (the outer service whose composition is
#                    checked at its public `call` boundary)
#
# Two paths through the same composition machinery are drilled:
#
#   1. :recover  - a `bind` chain receives UserService's legal Failure
#                  (legal under UserError, which is outside OrderError) and
#                  recovers it with `or` into a normal Success. The caller
#                  receives Success; the original foreign Failure object is
#                  the exact object `bind` propagated and stays intact.
#   2. :violate  - an `alt_map` rewrites the same kind of foreign Failure
#                  into a value that does NOT match OrderError. The terminal
#                  Failure is rejected at the outer boundary with
#                  Dry::Monads::InvalidFailureTypeError whose location points
#                  at the `alt_map` call site below.
#
# Additional drills cover generic constructors, `or_fmap`, the opt-in nature
# of the boundary (unregistered services keep legacy behaviour), and the
# unchanged constructor-level contract.
#
# Run (recommended, reproducible Ruby 3.3 + the bundled dry-monads):
#
#   sh .feedback/ruby-env.sh ruby examples/result_contract_boundary/contract_rehearsal.rb
#
# Or with any Ruby that has dry-monads available:
#
#   ruby -Ilib examples/result_contract_boundary/contract_rehearsal.rb

$LOAD_PATH.unshift(File.expand_path("../../lib", __dir__))

require "dry/monads"

module ResultContractRehearsal
  module Checks
    def self.results
      @results ||= []
    end

    def self.check(label, condition, detail = nil)
      results << [label, !!condition, detail]
      if condition
        puts "[ok]   #{label}"
      else
        puts "[FAIL] #{label}#{detail ? " -- #{detail}" : ""}"
      end
      condition
    end

    def self.summary
      passed = results.count { |_, ok, _| ok }
      failed = results.size - passed
      puts
      puts "Contract rehearsal: #{passed} passed, #{failed} failed (#{results.size} checks)"
      failed.zero?
    end
  end

  # --- Registered error types (distinct contracts per service) ---------------

  class ContractError < StandardError; end
  class UserError < ContractError; end
  class UserNotFound < UserError
    attr_reader :user_id

    def initialize(user_id)
      @user_id = user_id
      super("user #{user_id} was not found")
    end
  end

  class OrderError < ContractError; end
  class OrderCannotBePlaced < OrderError
    attr_reader :reason

    def initialize(reason)
      @reason = reason
      super("order cannot be placed: #{reason}")
    end
  end

  # A value deliberately outside the OrderService contract. It is not an
  # OrderError (nor even a ContractError); alt_map produces it.
  class OutOfContractSignal < StandardError
    attr_reader :note

    def initialize(note)
      @note = note
      super(note)
    end
  end

  # The recovered Success payload.
  FallbackOrder = Struct.new(:user_id, :reason, keyword_init: true)

  # --- Common base: every subclass gets the optional outer-boundary check ---

  class BaseService
    include Dry::Monads::Result::Contract::Boundary
  end

  # Service 1: owns the UserError contract.
  class UserService < BaseService
    include Dry::Monads::Result(UserError)

    def initialize(users = { 1 => "ada" })
      @users = users
      @calls = 0
    end

    attr_reader :calls

    # Returns a typed Failure legal under THIS service's registered contract.
    def find_user(user_id)
      @calls += 1
      if @users.key?(user_id)
        Success(user_id)
      else
        Failure(UserNotFound.new(user_id))
      end
    end
  end

  # A small external processor that speaks the *generic* constructors, as
  # legacy handlers in the business codebase do.
  class LegacyGateway
    def check(_user_id)
      Dry::Monads.Failure(:gateway_unavailable)
    end

    def healthy(_user_id)
      Dry::Monads.Success(:gateway_ok)
    end
  end

  # Service 2: owns the OrderError contract and composes external Results.
  class OrderService < BaseService
    include Dry::Monads::Result(OrderError)

    def initialize(user_service: UserService.new, gateway: LegacyGateway.new)
      @user_service = user_service
      @gateway = gateway
      @recovery_events = []
    end

    attr_reader :user_service, :gateway, :recovery_events, :original_user_failure,
                :bound_failure, :source_failure, :mapped_failure

    # Public entry point. The Contract::Boundary wrapper checks whatever
    # terminal Result this returns (or raises) against OrderError.
    def call(path, user_id = 1)
      case path
      when :recover
        recovered_path(user_id)
      when :violate
        violating_path(user_id)
      when :generic_recover
        generic_recovery_path(user_id)
      else
        raise ArgumentError, "unknown path #{path.inspect}"
      end
    end

    # Path A: the composition binds the other service's Result and receives
    # its legal Failure (a UserError, which does NOT satisfy OrderError),
    # then recovers with `or` into a normal Success.
    def recovered_path(user_id)
      user_result = @user_service.find_user(user_id)
      @original_user_failure = user_result

      # The outer pipeline starts on the service's own Success and binds a
      # handler that returns the collaborator's external Result.
      # `Success#bind` returns that Result verbatim; inside it,
      # `Failure#bind` short-circuits and returns the very same Failure
      # object without invoking the success branch.
      bound = Success(:order_pipeline).bind do |_stage|
        user_result.bind { |user| place_order_for(user) }
      end
      @bound_failure = bound

      # Recovery at the outer boundary: consume the foreign failure value and
      # hand the caller a normal Success carrying a fallback draft order.
      bound.or do |user_error|
        @recovery_events << [:recovered, user_error.class, user_error]
        Success(
          FallbackOrder.new(
            user_id: user_id,
            reason: user_error.is_a?(UserNotFound) ? :user_not_found : :upstream_failure
          )
        )
      end
    end

    # Path B: alt_map rewrites the upstream Failure into a value that breaks
    # this service's OrderError contract. The terminal Failure is rejected by
    # the boundary guard with a locatable error.
    def violating_path(user_id)
      source = @user_service.find_user(user_id)
      @source_failure = source

      mapped = source.alt_map do |_user_error| # @@ALT_MAP_SITE@@
        OutOfContractSignal.new("alt_map produced a value outside OrderError")
      end
      @mapped_failure = mapped
      mapped
    end

    # Extra drill: a generic-constructor external Failure threaded through
    # bind and recovered with `or_fmap` into a Success.
    def generic_recovery_path(user_id)
      gateway_result = @gateway.check(user_id)
      gateway_result
        .bind { |status| Success("order for #{user_id}: #{status}") }
        .or_fmap { |error_code| "fallback order for #{user_id} (#{error_code})" }
    end

    private

    def place_order_for(user_id)
      Success(OrderCannotBePlaced.new("unexpected success path"))
    end
  end

  # A service that opts into the boundary mixin but registers NO contract:
  # enforcement must stay off (contracts are optional).
  class UnregisteredBase
    include Dry::Monads::Result::Contract::Boundary
  end

  class LegacyUnregisteredService < UnregisteredBase
    def call
      Dry::Monads.Failure("any raw value is fine without a contract")
    end
  end

  # A plain service using only the original fixed mixin (constructor-level
  # validation), to confirm the legacy behaviour is unchanged.
  class ConstructorOnlyService
    include Dry::Monads::Result(Symbol)

    def call(value)
      Failure(value)
    end
  end

  def self.alt_map_line
    marker = "@@ALT_MAP_SITE@@"
    File.readlines(__FILE__).each_with_index do |line, index|
      return index + 1 if line.include?(marker) && line.include?("alt_map")
    end
    nil
  end

  def self.run
    checks = Checks

    user_service = UserService.new(users: { 1 => "ada" })
    order = OrderService.new(user_service: user_service)

    # ------------------------------------------------------------------
    # Path A: legal foreign failure through bind, recovered to Success.
    # ------------------------------------------------------------------
    recovered = order.call(:recover, 42)

    checks.check("path A returns a Result", recovered.is_a?(Dry::Monads::Result))
    checks.check("path A returns Success (intermediate failure was recovered)", recovered.success?)
    checks.check("path A does not return a Failure", !recovered.failure?)
    payload = recovered.value!
    checks.check("path A Success carries the fallback order",
                 payload.is_a?(FallbackOrder) && payload.user_id == 42 &&
                 payload.reason == :user_not_found,
                 payload.inspect)

    original = order.original_user_failure
    bound = order.bound_failure
    checks.check("path A observed the other service's Failure object",
                 original.is_a?(Dry::Monads::Result::Failure) &&
                 original.failure.is_a?(UserNotFound) && original.failure.user_id == 42)
    checks.check("path A bind propagated the ORIGINAL Failure object (identity)",
                 bound.equal?(original),
                 "bound=#{bound.inspect} original=#{original.inspect}")
    checks.check("path A original Failure value stays intact after recovery",
                 original.failure.is_a?(UserNotFound) && original.failure.message.include?("42"))
    checks.check("path A original Failure trace still locates UserService",
                 original.trace.to_s.include?("contract_rehearsal.rb") &&
                 original.trace.to_s.include?("find_user"),
                 original.trace)
    checks.check("path A recorded one recovery event carrying the foreign UserError value",
                 order.recovery_events.size == 1 &&
                 order.recovery_events.first[0] == :recovered &&
                 order.recovery_events.first[1] == UserNotFound &&
                 UserError === order.recovery_events.first[2],
                 order.recovery_events.inspect)
    checks.check("path A invoked UserService exactly once", user_service.calls == 1,
                 "calls=#{user_service.calls}")

    # The same foreign Failure WOULD violate OrderService's contract if it
    # were terminal there; recovery is precisely what keeps the success line
    # valid. This pins the boundary semantics: intermediate mismatches are
    # never judged.
    foreign_contract_violation = false
    begin
      Dry::Monads::Result::Contract.enforce!(original, OrderError)
    rescue Dry::Monads::InvalidFailureTypeError
      foreign_contract_violation = true
    end
    checks.check("the foreign UserError failure is outside OrderError (contracts differ)",
                 foreign_contract_violation)
    checks.check("Contract.enforce! accepts a conforming terminal Failure as the same object",
                 (terminal = user_service.find_user(999)).is_a?(Dry::Monads::Result::Failure) &&
                 Dry::Monads::Result::Contract.enforce!(terminal, UserError).equal?(terminal))
    checks.check("Contract.enforce! passes any Success regardless of history/constraint",
                 Dry::Monads::Result::Contract.enforce!(Dry::Monads.Success(:done), OrderError).success?)

    # ------------------------------------------------------------------
    # Path B: alt_map produces an out-of-contract terminal Failure.
    # ------------------------------------------------------------------
    expected_line = alt_map_line
    error =
      begin
        order.call(:violate, 7)
        nil
      rescue Dry::Monads::InvalidFailureTypeError => caught
        caught
      end

    # The service retained the original source Failure and the alt_map result
    # before the boundary wrapper raised, so both objects can be compared.
    source = order.source_failure
    mapped = order.mapped_failure

    checks.check("path B raises Dry::Monads::InvalidFailureTypeError on the caller path",
                 error.is_a?(Dry::Monads::InvalidFailureTypeError),
                 "got #{error.inspect}")
    checks.check("path B source is the original UserService Failure",
                 source.is_a?(Dry::Monads::Result::Failure) &&
                 source.failure.is_a?(UserNotFound) && source.failure.user_id == 7)
    checks.check("path B alt_map creates a NEW Failure object",
                 mapped.is_a?(Dry::Monads::Result::Failure) && !mapped.equal?(source))
    checks.check("path B mapped value is outside the OrderError contract",
                 mapped.failure.is_a?(OutOfContractSignal) &&
                 !OrderError.===(mapped.failure))
    checks.check("path B original source Failure is unchanged by alt_map",
                 source.failure.is_a?(UserNotFound) && source.failure.user_id == 7)
    checks.check("path B mapped Failure trace points at the alt_map call site",
                 mapped.trace.to_s.include?("contract_rehearsal.rb"),
                 mapped.trace)

    if error
      checks.check("path B error message keeps the established contract wording",
                   error.message ==
                     "Cannot create Failure from #{mapped.failure.inspect}, it doesn't meet the constraints",
                   error.message)
      checks.check("path B error exposes the rejected value",
                   error.failure.equal?(mapped.failure))
      checks.check("path B error carries the exact rejected Failure object",
                   error.failure_object.equal?(mapped))
      location_line =
        if error.location.to_s =~ /contract_rehearsal\.rb:(\d+)/
          Regexp.last_match(1).to_i
        end
      checks.check("path B error location is locatable to the alt_map line " \
                   "(marker line #{expected_line})",
                   expected_line && location_line == expected_line,
                   "location=#{error.location.inspect} parsed=#{location_line}")
      checks.check("path B error backtrace starts at the alt_map construction site",
                   error.backtrace.first.to_s =~ /contract_rehearsal\.rb:#{expected_line}/,
                   error.backtrace.first)
      checks.check("path B error location matches the mapped Failure trace",
                   error.location.to_s == mapped.trace.to_s,
                   "error=#{error.location.inspect} mapped=#{mapped.trace.inspect}")
    end

    checks.check("path B boundary rejected via the public #call entry (wrapper active)",
                 error && error.backtrace.any? { |frame| frame.include?("contract_rehearsal.rb") })

    # ------------------------------------------------------------------
    # Extra: generic constructors + or_fmap recovery stay on the success line.
    # ------------------------------------------------------------------
    generic_result = order.call(:generic_recover, 9)
    checks.check("generic-constructor path recovers to Success via or_fmap",
                 generic_result.success? && generic_result.value! == "fallback order for 9 (gateway_unavailable)",
                 generic_result.inspect)

    # ------------------------------------------------------------------
    # Optional contract: no registered constraint => no new enforcement.
    # ------------------------------------------------------------------
    legacy = LegacyUnregisteredService.new.call
    checks.check("boundary without a registered contract leaves legacy Failures untouched",
                 legacy.is_a?(Dry::Monads::Result::Failure) &&
                   legacy.failure == "any raw value is fine without a contract",
                 legacy.inspect)

    # ------------------------------------------------------------------
    # Backward compatibility: the original constructor-level contract and
    # its exact error message still work.
    # ------------------------------------------------------------------
    constructor_service = ConstructorOnlyService.new
    symbol_failure = constructor_service.call(:ok)
    checks.check("original fixed mixin still accepts registered types",
                 symbol_failure.is_a?(Dry::Monads::Result::Failure) && symbol_failure.failure == :ok)

    constructor_error =
      begin
        constructor_service.call("not a symbol")
        nil
      rescue Dry::Monads::InvalidFailureTypeError => caught
        caught
      end
    checks.check("original fixed mixin still rejects unregistered constructor values",
                 constructor_error.is_a?(Dry::Monads::InvalidFailureTypeError) &&
                   constructor_error.message ==
                     'Cannot create Failure from "not a symbol", it doesn\'t meet the constraints',
                 constructor_error&.message)

    puts
    puts "Scenario objects for manual inspection:"
    puts "  recovered        = #{recovered.inspect}"
    puts "  original failure= #{original.inspect} @ #{original.trace}"
    puts "  mapped failure  = #{mapped&.inspect}"
    puts "  mapped trace    = #{mapped&.trace}"
    puts "  contract error  = #{error&.class}: #{error&.message}"
    puts "  error location  = #{error&.location}"

    Checks.summary
  end
end

if File.expand_path(__FILE__) == File.expand_path($PROGRAM_NAME)
  exit(ResultContractRehearsal.run ? 0 : 1)
end
