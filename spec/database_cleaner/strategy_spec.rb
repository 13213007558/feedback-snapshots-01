require "database_cleaner/strategy"
require "database_cleaner/event_recorder"

class BlockFailure < StandardError; end
class CleanFailure < StandardError; end

class RecordingStrategy < DatabaseCleaner::Strategy
  attr_reader :lifecycle

  def initialize(clean_error: nil)
    super()
    @clean_error = clean_error
    @lifecycle = []
  end

  def start
    @lifecycle << :start
  end

  def clean
    @lifecycle << :clean
    raise @clean_error if @clean_error
  end
end

RSpec.describe DatabaseCleaner::Strategy do
  describe "default implementation" do
    it "does not provide a default implementation for #clean" do
      expect { described_class.new.clean }.to raise_exception(NotImplementedError)
    end

    it "rejects options" do
      expect { described_class.new(only: %w[a b c]) }.to \
        raise_exception(ArgumentError, "No options are available for the Strategy strategy.")
    end
  end

  describe "#cleaning" do
    it "runs start, the block and clean in order" do
      strategy = RecordingStrategy.new
      strategy.cleaning { strategy.lifecycle << :block }

      expect(strategy.lifecycle).to eq([:start, :block, :clean])
    end

    it "still runs clean when the block raises" do
      strategy = RecordingStrategy.new

      expect { strategy.cleaning { raise BlockFailure, "boom" } }.to \
        raise_exception(BlockFailure, "boom")
      expect(strategy.lifecycle).to eq([:start, :clean])
    end

    context "without a recorder" do
      it "behaves exactly as before and emits nothing" do
        strategy = RecordingStrategy.new
        expect { strategy.cleaning { :ok } }.not_to raise_error
        expect(strategy.lifecycle).to eq([:start, :clean])
      end
    end

    context "with a recorder" do
      subject(:strategy) { RecordingStrategy.new }

      let(:recorder) { DatabaseCleaner::EventRecorder.new }

      it "records nothing on a successful run" do
        strategy.cleaning(recorder: recorder) { :ok }

        expect(recorder.events).to be_empty
      end

      it "records the block error and the clean that still completes" do
        expect { strategy.cleaning(recorder: recorder) { raise BlockFailure, "boom" } }.to \
          raise_exception(BlockFailure, "boom")

        expect(recorder.events).to match([
          a_hash_including(event: :block_error, scope: 0, error: an_instance_of(BlockFailure)),
          a_hash_including(event: :clean_completed, scope: 0),
        ])
      end

      it "records a failing clean step when the block succeeds" do
        strategy = RecordingStrategy.new(clean_error: CleanFailure.new("clean boom"))

        expect { strategy.cleaning(recorder: recorder) { :ok } }.to \
          raise_exception(CleanFailure, "clean boom")

        expect(recorder.events).to match([
          a_hash_including(event: :clean_error, scope: 0, error: an_instance_of(CleanFailure)),
        ])
      end

      it "raises the clean error and chains the original block error as its cause" do
        strategy = RecordingStrategy.new(clean_error: CleanFailure.new("clean boom"))

        raised = nil
        begin
          strategy.cleaning(recorder: recorder) { raise BlockFailure, "block boom" }
        rescue => raised
        end

        expect(raised).to be_an_instance_of(CleanFailure)
        expect(raised.message).to eq("clean boom")
        expect(raised.cause).to be_an_instance_of(BlockFailure)
        expect(raised.cause.message).to eq("block boom")
      end

      it "accepts any object responding to #record" do
        sink = []
        def sink.record(event)
          self << event
        end

        expect { strategy.cleaning(recorder: sink) { raise BlockFailure, "boom" } }.to \
          raise_exception(BlockFailure)

        expect(sink.map { |event| event[:event] }).to eq([:block_error, :clean_completed])
      end

      it "separates nested scopes and preserves event order" do
        outer = RecordingStrategy.new
        inner = RecordingStrategy.new(clean_error: CleanFailure.new("inner clean boom"))

        raised = nil
        begin
          outer.cleaning(recorder: recorder) do
            inner.cleaning(recorder: recorder) do
              raise BlockFailure, "inner block boom"
            end
          end
        rescue => raised
        end

        expect(raised).to be_an_instance_of(CleanFailure)
        expect(raised.message).to eq("inner clean boom")
        expect(raised.cause).to be_an_instance_of(BlockFailure)

        expect(recorder.events).to match([
          a_hash_including(event: :block_error, scope: 1, error: an_instance_of(BlockFailure)),
          a_hash_including(event: :clean_error, scope: 1, error: an_instance_of(CleanFailure)),
          a_hash_including(event: :block_error, scope: 0, error: an_instance_of(CleanFailure)),
          a_hash_including(event: :clean_completed, scope: 0),
        ])
      end

      it "resets scope for independent runs sharing one recorder" do
        first = RecordingStrategy.new
        second = RecordingStrategy.new

        expect { first.cleaning(recorder: recorder) { raise BlockFailure, "one" } }.to \
          raise_exception(BlockFailure)
        expect { second.cleaning(recorder: recorder) { raise BlockFailure, "two" } }.to \
          raise_exception(BlockFailure)

        expect(recorder.events.map { |event| event[:scope] }).to all(eq(0))
      end
    end
  end
end
