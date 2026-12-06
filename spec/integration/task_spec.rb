# frozen_string_literal: true

require "concurrent/executor/single_thread_executor"

class ControlledExecutor < Concurrent::AbstractExecutorService
  def initialize
    @stopped = Concurrent::Event.new
    @queue = []
  end

  def post(*, &task)
    raise ArgumentError, "no block given" unless task
    return false unless running?

    @queue << task
    true
  end

  def <<(task)
    post(&task)
    self
  end

  def queued_jobs = @queue.dup

  def run(job)
    @queue.delete(job).call
  end

  def run_all_queued
    @queue.shift.call until @queue.empty?
  end

  def run_all_queued_except(*exempt)
    run(@queue.find { |job| !exempt.include?(job) }) until (@queue - exempt).empty?
  end

  def running? = !shutdown?

  def shuttingdown? = false

  def shutdown? = @stopped.set?

  def shutdown
    @stopped.set
    true
  end
  alias_method :kill, :shutdown

  def wait_for_termination(timeout = nil)
    @stopped.wait(timeout)
  end
end

RSpec.describe(Dry::Monads::Task) do
  include Dry::Monads::Result::Mixin
  include Dry::Monads::List::Mixin
  include Dry::Monads::Task::Mixin

  describe Dry::Monads::Task::Mixin do
    describe "custom executors" do
      before do
        module Test
          # IO-bound tasks
          IO = Concurrent::ThreadPoolExecutor.new
          # CPU-bound tasks
          CPU = Concurrent::SingleThreadExecutor.new

          class Operation
            include Dry::Monads::Result::Mixin
            include Dry::Monads::Task::Mixin[IO]
            include Dry::Monads::Do.for(:call)

            def call
              name, age = yield Task { "Jane" }, Task { 20 }
              # Ruby 2.5 supports nicer syntax
              # city = yield Task[CPU] { 'London' }
              city = yield Task[CPU, &-> { "London" }]

              Success(name: name, age: age, city: city)
            end
          end
        end
      end

      let(:operation) { Test::Operation.new }

      it "executes tasks on the given thread pool" do
        expect(operation.call).to eql(Success(name: "Jane", age: 20, city: "London"))
      end
    end
  end

  describe "global executor" do
    before do
      module Test
        class Operation
          include Dry::Monads::Result::Mixin
          include Dry::Monads::Task::Mixin
          include Dry::Monads::Do.for(:call)

          def call
            name, age = yield Task { "Jane" }, Task { 20 }
            city = yield Task { "London" }

            Success(name: name, age: age, city: city)
          end
        end
      end
    end

    let(:operation) { Test::Operation.new }

    it "executes tasks on the global thread pool" do
      expect(operation.call).to eql(Success(name: "Jane", age: 20, city: "London"))
    end
  end

  describe "list of tasks" do
    before do
      module Test
        class Operation
          include Dry::Monads::List::Mixin
          include Dry::Monads::Task::Mixin

          def call
            tasks = List::Task[Task { 1 }, Task { 2 }, Task { 3 }]

            tasks.traverse.to_result
          end
        end
      end
    end

    let(:operation) { Test::Operation.new }

    it "traverses the list" do
      expect(operation.call).to eql(Success(List([1, 2, 3])))
    end
  end

  describe "list of tasks with a controlled executor" do
    include Dry::Monads::Result::Mixin
    include Dry::Monads::List::Mixin
    include Dry::Monads::Task::Mixin

    let(:executor) { ControlledExecutor.new }
    let(:events) { [] }

    before do
      allow(Concurrent).to receive(:global_io_executor).and_return(executor)
    end

    def check(name, result)
      Dry::Monads::Task[executor] do
        events << [:started, name]
        events << [:finished, name]
        result
      end
    end

    it "collects successes in declaration order regardless of completion order" do
      sanctions = check(:sanctions, :sanctions_clear)
      aml = check(:aml, :aml_clear)
      kyc = check(:kyc, :kyc_clear)

      sanctions_job, aml_job, kyc_job = executor.queued_jobs

      aggregate = Dry::Monads::List::Task[sanctions, aml, kyc].traverse

      executor.run(kyc_job)

      expect(kyc).to be_complete
      expect(sanctions).not_to be_complete
      expect(aml).not_to be_complete
      expect(events).to eql([[:started, :kyc], [:finished, :kyc]])
      expect(aggregate).not_to be_complete

      executor.run(sanctions_job)

      expect(aggregate).not_to be_complete

      executor.run(aml_job)
      executor.run_all_queued

      expect(events).to eql(
        [
          [:started, :kyc], [:finished, :kyc],
          [:started, :sanctions], [:finished, :sanctions],
          [:started, :aml], [:finished, :aml]
        ]
      )
      expect(aggregate).to be_complete
      expect(aggregate.to_result).to eql(
        Success(List([:sanctions_clear, :aml_clear, :kyc_clear]))
      )
    end

    it "propagates a failure without settling or cancelling the other tasks" do
      boom = RuntimeError.new("aml check failed")

      sanctions = check(:sanctions, :sanctions_clear)
      aml = Dry::Monads::Task[executor] do
        events << [:started, :aml]
        raise boom
      end
      kyc = check(:kyc, :kyc_clear)

      sanctions_job, aml_job, kyc_job = executor.queued_jobs

      aggregate = Dry::Monads::List::Task[sanctions, aml, kyc].traverse

      executor.run(kyc_job)
      executor.run(aml_job)
      executor.run_all_queued_except(sanctions_job)

      expect(aml.to_result.failure).to be(boom)
      expect(kyc).to be_complete
      expect(kyc.value!).to eql(:kyc_clear)

      expect(sanctions).not_to be_complete
      expect(sanctions.to_s).to eql("Task(?)")
      expect(executor.queued_jobs).to eql([sanctions_job])
      expect(aggregate).not_to be_complete
      expect(aggregate.to_s).to eql("Task(?)")
      expect(events).to eql(
        [
          [:started, :kyc], [:finished, :kyc],
          [:started, :aml]
        ]
      )

      executor.run(sanctions_job)
      executor.run_all_queued

      expect(sanctions).to be_complete
      expect(sanctions.value!).to eql(:sanctions_clear)
      expect(aggregate).to be_complete
      result = aggregate.to_result
      expect(result).to be_failure
      expect(result.failure).to be(boom)
    end
  end
end
