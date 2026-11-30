RSpec.describe "temporary strategy selection while cleaning" do
  # Two self-contained fake adapters. Each fake ORM exposes a Default, an
  # Alternate and a Failing strategy. Every strategy records its own lifecycle
  # events into one shared log, so a spec can see precisely which instance
  # started and which one cleaned.
  class TemporaryStrategyError < StandardError; end

  class RecordingStrategy < DatabaseCleaner::Strategy
    class << self
      attr_accessor :events
    end

    # Build a named strategy class. Pass fail_start: true to make its #start
    # raise after recording the start event.
    def self.named(label, fail_start: false)
      Class.new(self) do
        define_singleton_method(:label) { label }
        define_method(:start) do
          RecordingStrategy.events << "#{label}#start"
          raise TemporaryStrategyError, "the second strategy could not start" if fail_start
        end
        define_method(:clean) do
          RecordingStrategy.events << "#{label}#clean"
        end
      end
    end

    def start
      RecordingStrategy.events << "#{self.class.label}#start"
    end

    def clean
      RecordingStrategy.events << "#{self.class.label}#clean"
    end
  end

  def fake_orm(orm_name, strategies)
    orm_module = Module.new
    stub_const "DatabaseCleaner::#{orm_name}", orm_module
    strategies.each do |strategy_name, strategy_class|
      stub_const "DatabaseCleaner::#{orm_name}::#{strategy_name}", strategy_class
    end
    orm_name
  end

  let(:events) { [] }

  before { RecordingStrategy.events = events }

  def build_adapters
    alpha_default   = RecordingStrategy.named("AlphaDefault")
    alpha_alternate = RecordingStrategy.named("AlphaAlternate")
    alpha_failing   = RecordingStrategy.named("AlphaFailing", fail_start: true)
    beta_default    = RecordingStrategy.named("BetaDefault")
    beta_alternate  = RecordingStrategy.named("BetaAlternate")
    beta_failing    = RecordingStrategy.named("BetaFailing", fail_start: true)

    alpha_orm = fake_orm("FakeAlpha", Default: alpha_default,
                                        Alternate: alpha_alternate,
                                        Failing: alpha_failing)
    beta_orm  = fake_orm("FakeBeta", Default: beta_default,
                                        Alternate: beta_alternate,
                                        Failing: beta_failing)

    {
      alpha_orm: alpha_orm,
      beta_orm: beta_orm,
      alpha_default: alpha_default,
      alpha_alternate: alpha_alternate,
      beta_default: beta_default,
      beta_alternate: beta_alternate,
    }
  end

  describe "two outer calls interleaved, the second entering a failing inner block" do
    let(:adapters) { build_adapters }
    let(:alpha) { DatabaseCleaner::Cleaner.new(adapters[:alpha_orm]) }
    let(:beta)  { DatabaseCleaner::Cleaner.new(adapters[:beta_orm]) }

    before do
      alpha.strategy = :default
      beta.strategy  = :default
    end

    it "cleans every strategy that started, leaves unstarted strategies alone, and re-raises the original error" do
      raised =
        begin
          # First outer call is already open (AlphaDefault started) when the
          # second outer call enters an inner block whose strategy fails to start.
          alpha.cleaning do
            beta.cleaning do
              beta.cleaning(:failing) { raise "inner block must not run" }
            end
          end
          nil
        rescue TemporaryStrategyError => error
          error
        end

      expect(raised).to be_a(TemporaryStrategyError)
      expect(raised.message).to eq("the second strategy could not start")

      # Each entered selection owns a start/clean pair, even the failing one
      # (its block never runs but its ensure still cleans). The healthy outer
      # call cleans during unwind; Alternate strategies were never selected.
      expect(events).to eq [
        "AlphaDefault#start",
        "BetaDefault#start",
        "BetaFailing#start",
        "BetaFailing#clean",
        "BetaDefault#clean",
        "AlphaDefault#clean",
      ]
      expect(events.grep(/Alternate/)).to be_empty
    end

    it "keeps each call's own selection when the interleaved call fails" do
      expect { alpha.cleaning { beta.cleaning(:failing) { } } }
        .to raise_error(TemporaryStrategyError)

      expect(events).to eq [
        "AlphaDefault#start",
        "BetaFailing#start",
        "BetaFailing#clean",
        "AlphaDefault#clean",
      ]
      expect(events.grep(/Alternate/)).to be_empty

      # Defaults registered for the rest of the process are untouched.
      expect(alpha.strategy).to be_a(adapters[:alpha_default])
      expect(beta.strategy).to be_a(adapters[:beta_default])
    end
  end

  describe "a new call after the failure, and recursion into a different strategy" do
    let(:adapters) { build_adapters }
    let(:cleaner) { DatabaseCleaner::Cleaner.new(adapters[:alpha_orm]) }

    before { cleaner.strategy = :default }

    it "lets a fresh call keep its own default after an earlier failure" do
      expect { cleaner.cleaning(:failing) { } }.to raise_error(TemporaryStrategyError)
      expect(cleaner.strategy).to be_a(adapters[:alpha_default])

      events.clear
      cleaner.cleaning { :new_call }

      expect(events).to eq ["AlphaDefault#start", "AlphaDefault#clean"]
    end

    it "captures the entry strategy so a recursively entered block can use another strategy" do
      cleaner.cleaning do
        cleaner.cleaning(:alternate) { :inner }
      end

      expect(events).to eq [
        "AlphaDefault#start",
        "AlphaAlternate#start",
        "AlphaAlternate#clean",
        "AlphaDefault#clean",
      ]
      expect(cleaner.strategy).to be_a(adapters[:alpha_default])
    end

    it "is unaffected by the registered strategy changing while the block is open" do
      inside = nil
      cleaner.cleaning do
        cleaner.strategy = :alternate
        inside = cleaner.strategy
        events.clear
      end

      expect(inside).to be_a(adapters[:alpha_alternate])
      # The still-open outer block was captured first, so it cleans the default.
      expect(events).to eq ["AlphaDefault#clean"]
    end

    it "accepts a strategy object directly and leaves it in charge of its own lifecycle" do
      strategy = adapters[:alpha_alternate].new

      cleaner.cleaning(strategy) { }

      expect(events).to eq ["AlphaAlternate#start", "AlphaAlternate#clean"]
      expect(cleaner.strategy).to be_a(adapters[:alpha_default])
    end
  end

  describe "the aggregate registry with two adapters" do
    let(:adapters) { build_adapters }
    let(:cleaners) { DatabaseCleaner::Cleaners.new }
    let(:alpha) { cleaners[adapters[:alpha_orm]] }
    let(:beta)  { cleaners[adapters[:beta_orm]] }

    before do
      alpha.strategy = :default
      beta.strategy  = :default
    end

    it "interleaves the per-database selections and isolates the failure to the selected strategy" do
      expect { alpha.cleaning { beta.cleaning(:failing) { } } }
        .to raise_error(TemporaryStrategyError)

      expect(events).to eq [
        "AlphaDefault#start",
        "BetaFailing#start",
        "BetaFailing#clean",
        "AlphaDefault#clean",
      ]
      expect(events.grep(/Alternate/)).to be_empty
      expect(alpha.strategy).to be_a(adapters[:alpha_default])
      expect(beta.strategy).to be_a(adapters[:beta_default])
    end
  end

  describe "direct clean and clean_with keep their original contract" do
    let(:adapters) { build_adapters }
    let(:cleaner) { DatabaseCleaner::Cleaner.new(adapters[:alpha_orm]) }

    before { cleaner.strategy = :default }

    it "clean runs the registered default strategy without starting it" do
      cleaner.clean

      expect(events).to eq ["AlphaDefault#clean"]
      expect(cleaner.strategy).to be_a(adapters[:alpha_default])
    end

    it "clean_with builds a one-off strategy, cleans it, returns it, and keeps the default" do
      returned = cleaner.clean_with(:alternate)

      expect(returned).to be_a(adapters[:alpha_alternate])
      expect(events).to eq ["AlphaAlternate#clean"]
      expect(cleaner.strategy).to be_a(adapters[:alpha_default])
    end
  end
end
