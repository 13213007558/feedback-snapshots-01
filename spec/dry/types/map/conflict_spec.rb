# frozen_string_literal: true

RSpec.describe Dry::Types::Map, "#merge conflict rules" do
  let(:normalized_key) do
    Dry::Types["coercible.string"].constructor { |key| key.to_s.downcase }
  end

  let(:map) do
    Dry::Types::Map.new(
      Hash,
      key_type: normalized_key,
      value_type: Dry::Types["strict.integer"]
    )
  end

  let(:local) { {"Theme" => 1, "retries" => 3} }
  let(:remote) { {"region" => 5, "timeout" => 9} }

  describe "#merge with non-conflicting sources" do
    it "coerces every source into one settings hash" do
      expect(map.merge(local: local, remote: remote)).to eql(
        "theme" => 1, "retries" => 3, "region" => 5, "timeout" => 9
      )
    end

    it "does not mutate the source hashes" do
      input = local.dup
      map.merge(local: input)
      expect(input).to eql(local)
    end

    it "concludes the same thing when the input order is reversed" do
      expect(map.merge(remote: remote, local: local))
        .to eql(map.merge(local: local, remote: remote))
    end

    it "coerces nested schema values per source" do
      nested = Dry::Types::Map.new(
        Hash,
        key_type: normalized_key,
        value_type: Dry::Types["hash"].schema(
          enabled: Dry::Types["params.bool"],
          level: Dry::Types["coercible.integer"]
        )
      )

      expect(nested.merge(local: {"Feature" => {enabled: "true", level: "2"}})).to eql(
        "feature" => {enabled: true, level: 2}
      )
    end
  end

  describe "the :reject rule" do
    subject(:strict_map) { map.with(on_conflict: :reject) }

    let(:dark) { {"theme" => 1} }
    let(:light) { {"Theme" => 2} }

    it "raises a MapConflictError describing the colliding field" do
      expect { strict_map.merge(local: dark, remote: light) }
        .to raise_error(Dry::Types::MapConflictError) do |error|
        expect(error.conflicts.size).to be(1)
        conflict = error.conflicts.first
        expect(conflict.key).to eql("theme")
        expect(conflict.sources).to eql(%i[local remote])
        expect(conflict.values).to eql([1, 2])
        expect(error.message).to include(
          'conflicting settings for key "theme": :local => 1, :remote => 2'
        )
      end
    end

    it "rejects identically when the source order is reversed" do
      messages = [
        -> { strict_map.merge(local: dark, remote: light) },
        -> { strict_map.merge(remote: light, local: dark) }
      ].map { |call|
        begin
          call.call
        rescue Dry::Types::MapConflictError => e
          e.message
        end
      }

      expect(messages.uniq.size).to be(1)
    end

    it "never exposes a half-built settings hash on rejection" do
      result = strict_map.try_merge(
        local: {"a" => 1, "b" => 2},
        remote: {"A" => 9}
      )

      expect(result).to be_a(Dry::Types::Result::Failure)
      expect(result.error).to be_a(Dry::Types::MapConflictError)
      expect(result.input).to eql(local: {"a" => 1, "b" => 2}, remote: {"A" => 9})
    end
  end

  describe "the :coalesce rule" do
    subject(:coalescing) { map.with(on_conflict: :coalesce) }

    it "keeps the value when all sources agree" do
      expect(coalescing.merge(local: {"theme" => 1}, remote: {"Theme" => 1})).to eql(
        "theme" => 1
      )
    end

    it "rejects when the sources disagree" do
      expect {
        coalescing.merge(local: {"theme" => 1}, remote: {"Theme" => 2})
      }.to raise_error(Dry::Types::MapConflictError)
    end

    it "is order-independent" do
      forwards = coalescing.merge(local: {"theme" => 1}, remote: {"Theme" => 1})
      backwards = coalescing.merge(remote: {"Theme" => 1}, local: {"theme" => 1})
      expect(backwards).to eql(forwards)
    end
  end

  describe "a custom callable rule" do
    it "receives a Conflict and uses its return value" do
      remote_wins = map.with(on_conflict: ->(conflict) {
        conflict.entries.find { |entry| entry[:source] == :remote }.fetch(:value)
      })

      expect(remote_wins.merge(local: {"theme" => 1}, remote: {"Theme" => 2})).to eql(
        "theme" => 2
      )
    end

    it "presents entries in canonical source order regardless of input order" do
      seen_orders = []
      rule = ->(conflict) {
        seen_orders << conflict.sources
        conflict.values.first
      }
      ruled = map.with(on_conflict: rule)

      ruled.merge(local: {"theme" => 1}, remote: {"Theme" => 1})
      ruled.merge(remote: {"Theme" => 1}, local: {"theme" => 1})

      expect(seen_orders).to all(eql(%i[local remote]))
    end

    it "rejects when the callable returns Undefined" do
      undecided = map.with(on_conflict: ->(_conflict) { Dry::Types::Undefined })
      expect {
        undecided.merge(local: {"theme" => 1}, remote: {"Theme" => 2})
      }.to raise_error(Dry::Types::MapConflictError)
    end

    it "rejects when the callable raises MapConflictError" do
      rejecting = map.with(on_conflict: ->(conflict) {
        raise Dry::Types::MapConflictError.new([conflict])
      })
      expect {
        rejecting.merge(local: {"theme" => 1}, remote: {"Theme" => 2})
      }.to raise_error(Dry::Types::MapConflictError)
    end

    it "lets any other exception raised by the callable propagate" do
      exploding = map.with(on_conflict: ->(_conflict) { raise "boom" })
      expect {
        exploding.merge(local: {"theme" => 1}, remote: {"Theme" => 2})
      }.to raise_error(RuntimeError, "boom")
    end
  end

  describe "#try_merge" do
    it "returns a Success for conflict-free sources" do
      result = map.try_merge(local: local, remote: remote)
      expect(result).to be_a(Dry::Types::Result::Success)
      expect(result.input).to eql(
        "theme" => 1, "retries" => 3, "region" => 5, "timeout" => 9
      )
    end

    it "wraps coercion failures without raising" do
      result = map.try_merge(local: {"theme" => "not-an-int"})
      expect(result).to be_a(Dry::Types::Result::Failure)
      expect(result.error).to be_a(Dry::Types::MultipleError)
    end

    it "fails when a source is not a hash" do
      result = map.try_merge(local: 1)
      expect(result).to be_a(Dry::Types::Result::Failure)
      expect(result.error.message).to include("all sources must be instances of Hash")
    end
  end

  describe "#on_conflict" do
    it "defaults to nil so plain Map behavior is preserved" do
      expect(map.on_conflict).to be_nil
    end

    it "survives #with" do
      expect(map.with(on_conflict: :reject).on_conflict).to be(:reject)
    end

    it "rejects unknown symbolic rules" do
      expect {
        map.with(on_conflict: :bogus).merge(local: {"a" => 1}, remote: {"a" => 2})
      }.to raise_error(ArgumentError, /unknown conflict rule :bogus/)
    end
  end
end
