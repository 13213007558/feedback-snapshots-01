# frozen_string_literal: true

RSpec.describe Dry::Monads::Result::Contract do
  result = Dry::Monads::Result
  success = result::Success
  failure = result::Failure

  describe ".enforce!" do
    it "returns Success untouched for any constraint" do
      value = success.new(:done)
      expect(described_class.enforce!(value, Class.new)).to equal(value)
      expect(described_class.enforce!(value, Symbol)).to equal(value)
    end

    it "returns a conforming Failure as the same object" do
      error = ContractBoundarySpecOrderError.new("rejected")
      value = failure.new(error)
      expect(described_class.enforce!(value, ContractBoundarySpecOrderError)).to equal(value)
    end

    it "raises InvalidFailureTypeError for a terminal Failure outside the constraint" do
      bad = ContractBoundarySpecOutOfContract.new("mapped")
      value = failure.new(bad, "spec/integration/result_contract_boundary_spec.rb:1:in `alt_map'")

      expect { described_class.enforce!(value, ContractBoundarySpecOrderError) }
        .to raise_error(
          Dry::Monads::InvalidFailureTypeError,
          "Cannot create Failure from #{bad.inspect}, it doesn't meet the constraints"
        )
    end

    it "exposes the rejected value and the construction location" do
      bad = ContractBoundarySpecOutOfContract.new("mapped")
      location = "spec/integration/result_contract_boundary_spec.rb:42:in `violating_path'"
      value = failure.new(bad, location)

      begin
        described_class.enforce!(value, ContractBoundarySpecOrderError)
      rescue Dry::Monads::InvalidFailureTypeError => error
        expect(error.failure).to equal(bad)
        expect(error.failure_object).to equal(value)
        expect(error.location).to eq(location)
        expect(error.backtrace.first).to eq(location)
      else
        raise "expected InvalidFailureTypeError"
      end
    end

    it "raises TypeError for non-Result values" do
      expect { described_class.enforce!("nope", Symbol) }.to raise_error(TypeError, /Dry::Monads::Result/)
    end
  end

  describe "Dry::Monads::Result(error) constraint registration" do
    it "exposes the registered constraint on the including class" do
      service = Class.new do
        include Dry::Monads::Result(ContractBoundarySpecUserError)
      end

      expect(service.result_failure_constraint).to eq(ContractBoundarySpecUserError)
    end

    it "lets subclasses register a different constraint" do
      base = Class.new do
        include Dry::Monads::Result(ContractBoundarySpecContractError)
      end
      user_service = Class.new(base) do
        include Dry::Monads::Result(ContractBoundarySpecUserError)
      end
      order_service = Class.new(base) do
        include Dry::Monads::Result(ContractBoundarySpecOrderError)
      end

      expect(base.result_failure_constraint).to eq(ContractBoundarySpecContractError)
      expect(user_service.result_failure_constraint).to eq(ContractBoundarySpecUserError)
      expect(order_service.result_failure_constraint).to eq(ContractBoundarySpecOrderError)
    end
  end

  describe Dry::Monads::Result::Contract::Boundary do
    it "checks the terminal result of the public #call against the registered contract" do
      service = ContractBoundarySpecOrderService.new

      recovered = service.call(:recover, 42)

      expect(recovered).to be_a(Dry::Monads::Result::Success)
      expect(recovered.value!).to eq(recovered: ContractBoundarySpecUserNotFound, user_id: 42)
      expect(service.bound_failure).to equal(service.original_failure)
      expect(service.original_failure.failure).to be_a(ContractBoundarySpecUserNotFound)
    end

    it "does not reject a Success because an intermediate foreign Failure existed" do
      service = ContractBoundarySpecOrderService.new

      expect { service.call(:recover, 1) }.not_to raise_error
      expect(service.call(:recover, 1)).to be_success
    end

    it "raises a locatable InvalidFailureTypeError for an alt_map out-of-contract final Failure" do
      service = ContractBoundarySpecOrderService.new

      expect { service.call(:violate, 7) }
        .to raise_error(Dry::Monads::InvalidFailureTypeError) do |error|
          expect(error.failure).to be_a(ContractBoundarySpecOutOfContract)
          expect(error.failure_object).to equal(service.mapped_failure)
          expect(error.location).to eq(service.mapped_failure.trace)
          expect(error.location).to include("result_contract_boundary_spec.rb")
          expect(error.backtrace.first).to include("result_contract_boundary_spec.rb")
          expect(error.backtrace.first).to match(/:(\d+):in/)
        end

      expect(service.source_failure.failure).to be_a(ContractBoundarySpecUserNotFound)
      expect(service.mapped_failure).to be_a(Dry::Monads::Result::Failure)
      expect(service.mapped_failure).not_to equal(service.source_failure)
    end

    it "preserves a conforming terminal Failure object through the boundary check" do
      service = ContractBoundarySpecOrderService.new
      order_error = ContractBoundarySpecOrderError.new("blocked")
      terminal = service.Failure(order_error)

      checked =
        Dry::Monads::Result::Contract.enforce!(
          terminal,
          service.class.result_failure_constraint
        )

      expect(checked).to equal(terminal)
    end

    it "leaves services without a registered constraint unchecked" do
      legacy = ContractBoundarySpecLegacyService.new

      result = legacy.call
      expect(result).to be_a(Dry::Monads::Result::Failure)
      expect(result.failure).to eq("raw value")
    end
  end
end

# --- Scenario services shared by the boundary examples -----------------------

class ContractBoundarySpecContractError < StandardError; end
class ContractBoundarySpecUserError < ContractBoundarySpecContractError; end
class ContractBoundarySpecUserNotFound < ContractBoundarySpecUserError
  attr_reader :user_id

  def initialize(user_id)
    @user_id = user_id
    super("user #{user_id} missing")
  end
end
class ContractBoundarySpecOrderError < ContractBoundarySpecContractError; end
class ContractBoundarySpecOutOfContract < StandardError; end

class ContractBoundarySpecBaseService
  include Dry::Monads::Result::Contract::Boundary
end

class ContractBoundarySpecUserService < ContractBoundarySpecBaseService
  include Dry::Monads::Result(ContractBoundarySpecUserError)

  def find_user(user_id)
    Failure(ContractBoundarySpecUserNotFound.new(user_id))
  end
end

class ContractBoundarySpecOrderService < ContractBoundarySpecBaseService
  include Dry::Monads::Result(ContractBoundarySpecOrderError)

  attr_reader :original_failure, :bound_failure, :source_failure, :mapped_failure

  def initialize(user_service: ContractBoundarySpecUserService.new)
    @user_service = user_service
  end

  def call(path, user_id = 1)
    case path
    when :recover
      recover_path(user_id)
    when :violate
      violate_path(user_id)
    else
      raise ArgumentError, "unknown path #{path.inspect}"
    end
  end

  def recover_path(user_id)
    user_result = @user_service.find_user(user_id)
    @original_failure = user_result

    bound = Success(:order_pipeline).bind do |_stage|
      user_result.bind { |_user| raise "Success branch must not run on a Failure" }
    end
    @bound_failure = bound

    bound.or do |error|
      Success(recovered: error.class, user_id: user_id)
    end
  end

  def violate_path(user_id)
    source = @user_service.find_user(user_id)
    @source_failure = source

    mapped = source.alt_map do |_error| # @@RSPEC_ALT_MAP_SITE@@
      ContractBoundarySpecOutOfContract.new("outside OrderError")
    end
    @mapped_failure = mapped
    mapped
  end
end

class ContractBoundarySpecLegacyService < ContractBoundarySpecBaseService
  def call
    Dry::Monads.Failure("raw value")
  end
end
