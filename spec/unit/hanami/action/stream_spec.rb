# frozen_string_literal: true

RSpec.describe Hanami::Action::Stream do
  describe "#initialize" do
    it "accepts an enumerable of chunks" do
      expect { described_class.new(["a"]) }.not_to raise_error
    end

    it "accepts a block" do
      expect { described_class.new { |out| out << "a" } }.not_to raise_error
    end

    it "raises if given both an enumerable and a block" do
      expect { described_class.new(["a"]) { |out| out << "b" } }.to raise_error(
        ArgumentError, /either an enumerable of chunks or a block/
      )
    end

    it "raises if given neither an enumerable nor a block" do
      expect { described_class.new }.to raise_error(
        ArgumentError, /either an enumerable of chunks or a block/
      )
    end

    it "raises if given a length together with a grant" do
      grant = described_class::Grant.new { true }

      expect { described_class.new(%w[a], length: 1, grant:) }.to raise_error(
        ArgumentError, /cannot promise a length/
      )
    end
  end

  describe "#each" do
    it "yields the chunks of an enumerable" do
      chunks = []
      described_class.new(%w[a b c]).each { |chunk| chunks << chunk }

      expect(chunks).to eq %w[a b c]
    end

    it "yields the chunks written by a block" do
      chunks = []
      described_class.new { |out| out << "a" << "b" }.each { |chunk| chunks << chunk }

      expect(chunks).to eq %w[a b]
    end

    it "yields lazily, chunk by chunk" do
      yielded = []
      source = Enumerator.new { |y|
        yielded << :first
        y << "a"
        yielded << :second
        y << "b"
      }

      described_class.new(source).each.first

      expect(yielded).to eq [:first]
    end

    it "returns an enumerator when given no block" do
      expect(described_class.new(%w[a b]).each.to_a).to eq %w[a b]
    end

    it "raises if a chunk is not a String" do
      expect { described_class.new([1]).each { |chunk| chunk } }.to raise_error(
        Hanami::Action::StreamError, /Received `Integer'/
      )
    end

    it "raises if the stream is closed" do
      stream = described_class.new(%w[a])
      stream.close

      expect { stream.each { |chunk| chunk } }.to raise_error(
        Hanami::Action::StreamError, /This stream is closed/
      )
    end
  end

  describe "#close" do
    it "closes the enumerable, if it can be closed" do
      source = Class.new {
        attr_reader :closed

        def each(*); end

        def close = @closed = true
      }.new

      expect { described_class.new(source).close }
        .to change { source.closed }.to true
    end

    it "closes only once" do
      source = double(:source, each: nil)
      allow(source).to receive(:close)

      stream = described_class.new(source)
      2.times { stream.close }

      expect(source).to have_received(:close).once
    end

    it "does nothing for an enumerable that cannot be closed" do
      expect { described_class.new(%w[a]).close }.not_to raise_error
    end
  end

  describe "#closed?" do
    it "returns false until the stream is closed" do
      stream = described_class.new(%w[a])

      expect { stream.close }
        .to change { stream.closed? }
        .from(false).to true
    end
  end

  describe "#length" do
    it "is nil by default" do
      expect(described_class.new(%w[a]).length).to be nil
    end

    it "returns the given length" do
      expect(described_class.new(%w[a], length: 1).length).to eq 1
    end
  end

  describe "#empty?" do
    it "returns false" do
      expect(described_class.new(%w[a]).empty?).to be false
    end
  end

  it "does not respond to #to_ary, which would let a server buffer it" do
    expect(described_class.new(%w[a])).not_to respond_to(:to_ary)
  end

  describe "a grant" do
    it "checks the approval before each chunk" do
      calls = 0
      grant = described_class::Grant.new { calls += 1; true }

      described_class.new(%w[a b c], grant:).each { |chunk| chunk }

      # Once before each of the three chunks, plus once before finding the source exhausted.
      expect(calls).to eq 4
    end

    it "checks the approval before reading the next chunk from the source" do
      read = []
      source = Class.new {
        define_method(:each) do |&block|
          %w[a b].each { |chunk| read << chunk; block.call(chunk) }
        end
      }.new

      allowed = true
      grant = described_class::Grant.new { allowed }
      stream = described_class.new(source, grant:)

      expect {
        stream.each do |chunk|
          allowed = false
        end
      }.to raise_error(Hanami::Action::StreamAbortedError)

      expect(read).to eq %w[a]
      expect(stream.chunks_sent).to eq 1
    end

    it "reports the chunks it sent" do
      grant = described_class::Grant.new { true }
      stream = described_class.new(%w[a b], grant:)

      stream.each { |chunk| chunk }

      expect(stream.chunks_sent).to eq 2
    end

    it "counts only the chunks the client actually received" do
      allowed = true
      grant = described_class::Grant.new { allowed }

      stream = described_class.new(%w[a b c], grant:)
      delivered = []

      expect {
        stream.each do |chunk|
          delivered << chunk
          allowed = false
        end
      }.to raise_error(Hanami::Action::StreamAbortedError)

      expect(delivered).to eq %w[a]
      expect(stream.chunks_sent).to eq 1
    end
  end

  describe "when a grant stops authorizing the stream" do
    let(:source) { Class.new {
      attr_reader :close_count

      def initialize(chunks)
        @chunks = chunks
        @close_count = 0
      end

      def each(&block)
        @chunks.each(&block)
      end

      def close
        @close_count += 1
      end
    }.new(%w[a b c]) }

    let(:grant) {
      described_class::Grant.new(id: "export-42", abort_reason: "the download approval was withdrawn") { false }
    }

    it "raises StreamAbortedError with the reason and the chunks sent" do
      stream = described_class.new(source, grant:)

      expect { stream.each { |chunk| chunk } }.to raise_error(
        Hanami::Action::StreamAbortedError
      ) { |error|
        expect(error.reason).to eq "the download approval was withdrawn"
        expect(error.chunks_sent).to eq 0
        expect(error.grant_id).to eq "export-42"
      }
    end

    it "closes its source" do
      stream = described_class.new(source, grant:)

      expect { stream.each { |chunk| chunk } }.to raise_error(Hanami::Action::StreamAbortedError)
      expect(source.close_count).to eq 1
      expect(stream).to be_closed
    end

    it "records the abort reason and trailers" do
      stream = described_class.new(source, grant:)

      expect { stream.each { |chunk| chunk } }.to raise_error(Hanami::Action::StreamAbortedError)

      expect(stream).to be_aborted
      expect(stream.abort_reason).to eq "the download approval was withdrawn"
      expect(stream.trailers).to eq(
        "x-stream-aborted" => "true",
        "x-stream-abort-reason" => "the download approval was withdrawn",
        "x-stream-chunks-sent" => "0"
      )
    end

    it "reports no trailers for a stream that did not abort" do
      stream = described_class.new(%w[a], grant: described_class::Grant.new { true })

      stream.each { |chunk| chunk }

      expect(stream).not_to be_aborted
      expect(stream.abort_reason).to be nil
      expect(stream.trailers).to eq({})
    end

    it "closes its source when enumeration raises" do
      source = Class.new {
        attr_reader :closed

        def each
          yield "a"
          raise "source failed"
        end

        def close = @closed = true
      }.new

      stream = described_class.new(source, grant: described_class::Grant.new { true })

      expect { stream.each { |chunk| chunk } }.to raise_error(RuntimeError, "source failed")
      expect(source.closed).to be true
      expect(stream).to be_closed
      expect(stream).not_to be_aborted
    end
  end

  describe "grant reuse" do
    it "refuses to give one grant to two streams" do
      grant = described_class::Grant.new { true }
      described_class.new(%w[a], grant:)

      expect { described_class.new(%w[b], grant:) }.to raise_error(
        Hanami::Action::GrantReusedError, /already been used/
      )
    end

    it "reports the grant as used once it is given to a stream" do
      grant = described_class::Grant.new { true }

      expect { described_class.new(%w[a], grant:) }
        .to change { grant.used? }.from(false).to true
    end
  end

  describe "#continue" do
    it "raises for a stream that did not abort" do
      stream = described_class.new(%w[a], grant: described_class::Grant.new { true })
      stream.each { |chunk| chunk }

      expect { stream.continue(grant: described_class::Grant.new { true }, chunks: %w[b]) }
        .to raise_error(Hanami::Action::StreamError, /did not abort/)
    end

    it "makes an independent stream with a fresh grant" do
      allowed = true
      first_grant = described_class::Grant.new(id: "first") { allowed }
      stream = described_class.new(%w[a b], grant: first_grant)

      delivered = []
      expect {
        stream.each do |chunk|
          delivered << chunk
          allowed = false
        end
      }.to raise_error(Hanami::Action::StreamAbortedError)

      remaining = %w[b c]
      continuation = stream.continue(
        grant: described_class::Grant.new(id: "second") { true },
        chunks: remaining
      )

      chunks = []
      continuation.each { |chunk| chunks << chunk }

      expect(chunks).to eq remaining
      expect(continuation.grant.id).to eq "second"
      expect(continuation.grant).not_to be stream.grant
    end

    it "refuses to continue with the grant of the aborted stream" do
      allowed = true
      grant = described_class::Grant.new { allowed }
      stream = described_class.new(%w[a b], grant:)

      expect {
        stream.each { |chunk| allowed = false }
      }.to raise_error(Hanami::Action::StreamAbortedError)

      expect { stream.continue(grant:, chunks: %w[b]) }.to raise_error(
        Hanami::Action::GrantReusedError
      )
    end
  end

  describe Hanami::Action::Stream::Grant do
    it "requires an approval block" do
      expect { described_class.new }.to raise_error(ArgumentError, /block/)
    end

    it "generates an id when none is given" do
      expect(described_class.new { true }.id).to match(/\A[0-9a-f-]{36}\z/)
    end

    it "keeps the given id and abort reason" do
      grant = described_class.new(id: "export-42", abort_reason: "withdrawn") { true }

      expect(grant.id).to eq "export-42"
      expect(grant.abort_reason).to eq "withdrawn"
    end

    it "reports whether the approval holds" do
      allowed = true
      grant = described_class.new { allowed }

      expect(grant.granted?).to be true
      allowed = false
      expect(grant.granted?).to be false
    end
  end
end
