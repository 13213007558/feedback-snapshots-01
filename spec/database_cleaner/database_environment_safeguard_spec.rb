require "database_cleaner-core"

RSpec.describe "pre-clean database environment safeguard" do
  # Two in-memory stand-ins for real databases. Each connection records every
  # call made against it and counts how many times it was actually cleaned.
  class InMemoryConnection
    attr_reader :environment, :name, :call_log
    attr_accessor :clean_count

    def initialize(name:, environment:)
      @name = name
      @environment = environment
      @call_log = []
      @clean_count = 0
    end

    def identify
      @call_log << :identity
      self
    end

    def clean!
      @call_log << :clean
      @clean_count += 1
    end
  end

  # Adapter module + strategy. The adapter owns identity extraction, building a
  # DatabaseIdentity from the connection it is wired to via its +db+ key.
  module InMemory
    CONNECTIONS = {}

    class Truncation < DatabaseCleaner::Strategy
      def clean
        connection.clean!
      end

      def database_identity
        connection.identify
        DatabaseCleaner::DatabaseIdentity.new(
          orm: :in_memory,
          db: db,
          environment: connection.environment,
          url: "memory://#{connection.name}"
        )
      end

      private

        def connection
          InMemory::CONNECTIONS.fetch(db)
        end
    end
  end

  let(:safe_connection) do
    InMemoryConnection.new(name: "first", environment: "test")
  end

  let(:wrong_connection) do
    InMemoryConnection.new(name: "second", environment: "production")
  end

  let(:cleaners) { DatabaseCleaner::Cleaners.new }

  before do
    InMemory::CONNECTIONS[:first] = safe_connection
    InMemory::CONNECTIONS[:second] = wrong_connection
    allow(DatabaseCleaner).to receive(:target_environment).and_return("test")
  end

  context "with two explicit strategies" do
    before do
      cleaners[:in_memory, db: :first].strategy = InMemory::Truncation.new
      cleaners[:in_memory, db: :second].strategy = InMemory::Truncation.new
    end

    it "verifies the full identity list, aborts the batch, and never cleans" do
      expect { cleaners.clean }.to raise_error(DatabaseCleaner::Safeguard::Error::WrongEnvironment)

      # Pre-check extraction happened on both connections before the abort.
      expect(safe_connection.call_log).to eq(%i[identity])
      expect(wrong_connection.call_log).to eq(%i[identity])

      # The batch stopped before any cleaning: the first connection was never cleaned.
      expect(safe_connection.clean_count).to eq(0)
      expect(wrong_connection.clean_count).to eq(0)
    end

    it "lists every inspected identity in the raised error" do
      begin
        cleaners.clean
      rescue DatabaseCleaner::Safeguard::Error::WrongEnvironment => error
        message = error.message
        expect(message).to include("in_memory[first]")
        expect(message).to include("in_memory[second]")
        expect(message).to include("environment=production")
      else
        raise "expected a WrongEnvironment error"
      end
    end

    it "runs the same guard through start, clean, cleaning and clean_with" do
      expect { cleaners.start }.to raise_error(DatabaseCleaner::Safeguard::Error::WrongEnvironment)
      expect { cleaners.cleaning { } }.to raise_error(DatabaseCleaner::Safeguard::Error::WrongEnvironment)
      expect { cleaners.clean_with(:truncation) }.to raise_error(DatabaseCleaner::Safeguard::Error::WrongEnvironment)

      expect(safe_connection.clean_count).to eq(0)
      expect(wrong_connection.clean_count).to eq(0)
    end
  end

  context "with a default (null) strategy alongside an explicit one" do
    before do
      # No strategy assigned -> NullStrategy, which opts out of identity checks.
      cleaners[:in_memory, db: :first]
      cleaners[:in_memory, db: :second].strategy = InMemory::Truncation.new
    end

    it "still applies the unified guard and stops the whole batch" do
      expect(cleaners[:in_memory, db: :first].strategy).to be_a(DatabaseCleaner::NullStrategy)

      expect { cleaners.clean }.to raise_error(DatabaseCleaner::Safeguard::Error::WrongEnvironment)

      expect(wrong_connection.call_log).to eq(%i[identity])
      expect(wrong_connection.clean_count).to eq(0)
    end
  end

  context "when every connection targets the expected environment" do
    let(:wrong_connection) do
      InMemoryConnection.new(name: "second", environment: "test")
    end

    before do
      cleaners[:in_memory, db: :first].strategy = InMemory::Truncation.new
      cleaners[:in_memory, db: :second].strategy = InMemory::Truncation.new
    end

    it "passes the pre-check and cleans every connection once" do
      expect { cleaners.clean }.to_not raise_error

      expect(safe_connection.call_log).to eq(%i[identity clean])
      expect(wrong_connection.call_log).to eq(%i[identity clean])
      expect(safe_connection.clean_count).to eq(1)
      expect(wrong_connection.clean_count).to eq(1)
    end
  end
end
