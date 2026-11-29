# frozen_string_literal: true

RSpec.describe "Streaming a response body" do
  # Returns the Rack triplet that a web server would receive, checked by `Rack::Lint`.
  def rack_response(action, path = "/", **options)
    Rack::Lint
      .new(->(env) { action.new.call(env).to_a })
      .call(Rack::MockRequest.env_for(path, **options))
  end

  # Reads a Rack body, returning the chunks the client received and the error, if any, the server
  # would see after the headers were sent.
  def read_body(body, after_chunk: nil)
    chunks = []
    error = nil

    begin
      body.each do |chunk|
        chunks << chunk
        after_chunk&.call(chunks)
      end
    rescue Hanami::Action::StreamAbortedError => exception
      error = exception
    ensure
      body.close
    end

    [chunks, error]
  end

  # The stream behind a Rack body. `Rack::Lint` wraps the body to check it, so the stream is
  # captured as the action creates it.
  let(:streams) { [] }

  # A stream source that records what was actually read from it, and when it was closed.
  let(:tracking_source_class) {
    Class.new {
      attr_reader :read, :close_count

      def initialize(chunks)
        @chunks = chunks
        @read = []
        @close_count = 0
      end

      def each
        @chunks.each do |chunk|
          @read << chunk
          yield chunk
        end
      end

      def close
        @close_count += 1
      end
    }
  }

  describe "an action that streams from a block" do
    let(:action) {
      Class.new(Hanami::Action) do
        def handle(*, response)
          response.stream { |out| 3.times { |i| out << "row #{i}\n" } }
        end
      end
    }

    it "sends a valid Rack response with no content-length" do
      status, headers, _body = rack_response(action)

      expect(status).to be 200
      expect(headers).not_to have_key("content-length")
    end

    it "sends the body in chunks" do
      _status, _headers, body = rack_response(action)

      chunks = []
      body.each { |chunk| chunks << chunk }

      expect(chunks).to eq ["row 0\n", "row 1\n", "row 2\n"]
    end
  end

  describe "an action that streams from an enumerable" do
    let(:action) {
      Class.new(Hanami::Action) do
        def handle(*, response)
          response.stream(["row 0\n", "row 1\n"])
        end
      end
    }

    it "sends the body in chunks" do
      _status, _headers, body = rack_response(action)

      chunks = []
      body.each { |chunk| chunks << chunk }

      expect(chunks).to eq ["row 0\n", "row 1\n"]
    end
  end

  describe "a stream that the response never sends" do
    it "is closed when a HEAD request empties the body" do
      stream = Hanami::Action::Stream.new { |out| out << "row" }
      action = Class.new(Hanami::Action) do
        define_method(:handle) { |*, response| response.body = stream }
      end

      rack_response(action, "/", method: "HEAD")

      expect(stream.closed?).to be true
    end

    it "is closed when the action halts" do
      stream = Hanami::Action::Stream.new { |out| out << "row" }
      action = Class.new(Hanami::Action) do
        define_method(:handle) do |*, response|
          response.body = stream
          halt 500
        end
      end

      rack_response(action)

      expect(stream.closed?).to be true
    end
  end

  describe "an action that streams lazily" do
    let(:built) { [] }

    let(:action) {
      rows = built

      Class.new(Hanami::Action) do
        define_method(:handle) do |*, response|
          response.stream do |out|
            3.times { |i|
              rows << i
              out << "row #{i}\n"
            }
          end
        end
      end
    }

    it "builds each chunk only when the server reads it" do
      _status, _headers, body = rack_response(action)
      expect(built).to be_empty

      # Reading one chunk is the point: the rest of the body is not built yet.
      body.each { break } # rubocop:disable Lint/UnreachableLoop
      expect(built).to eq [0]
    end
  end

  describe "an action that sends a file" do
    let(:file) { Pathname.new("spec/support/fixtures/test.txt") }

    let(:action) {
      Class.new(Hanami::Action) do
        def handle(*, response)
          response.unsafe_send_file("spec/support/fixtures/test.txt")
        end
      end
    }

    it "sends the file as a stream, with a content-length" do
      response = action.new.call(Rack::MockRequest.env_for("/"))

      expect(response.body).to be_a Hanami::Action::Stream
      expect(response.to_a[1]["content-length"]).to eq file.size.to_s
    end

    it "sends a valid Rack response with the contents of the file" do
      status, headers, body = rack_response(action)

      chunks = []
      body.each { |chunk| chunks << chunk }

      expect(status).to be 200
      expect(headers["content-length"]).to eq file.size.to_s
      expect(chunks.join).to eq file.read
    end

    it "sends the length of the file, not of the body it replaces" do
      replaced_body = "x" * (file.size + 1)

      action = Class.new(Hanami::Action) do
        define_method(:handle) do |*, response|
          response.body = replaced_body
          response.unsafe_send_file("spec/support/fixtures/test.txt")
        end
      end

      _status, headers, body = rack_response(action)

      expect(headers["content-length"]).to eq file.size.to_s

      chunks = []
      body.each { |chunk| chunks << chunk }

      expect(chunks.join).to eq file.read
    end
  end

  describe "a bare `Stream` constant" do
    it "resolves inside an action class" do
      # A `Class.new` block keeps the constant lookup of this file, so it cannot show this.
      # `class_eval` with a string gives the same lookup as a real class body, which is where
      # the affordance applies.
      action = Class.new(Hanami::Action)
      action.class_eval(<<~RUBY, __FILE__, __LINE__ + 1)
        def handle(*, response)
          response.body = Stream.new { |out| out << "row" }
        end
      RUBY

      response = action.new.call(Rack::MockRequest.env_for("/"))

      expect(response.body).to be_a Hanami::Action::Stream
    end
  end

  describe "a stream authorized chunk by chunk" do
    let(:chunks) { ["row 0\n", "row 1\n", "row 2\n"] }

    let(:source) { tracking_source_class.new(chunks) }

    # The approval starts active. The spec withdraws it between chunks, the way a business does
    # when access is revoked while a download is in flight.
    let(:approval) { {allowed: true} }

    let(:grant) {
      Hanami::Action::Stream::Grant.new(
        id: "export-42",
        abort_reason: "download access was revoked"
      ) { approval[:allowed] }
    }

    # The stream the action made, kept so the spec can inspect it after `Rack::Lint` wraps the
    # response body.
    let(:created) { [] }

    let(:action) {
      the_source = source
      the_grant = grant
      made = created

      Class.new(Hanami::Action) do
        define_method(:handle) do |*, response|
          response.headers["x-download-id"] = "42"
          made << response.stream(the_source, grant: the_grant)
        end
      end
    }

    def withdraw_after_first_chunk(approval)
      ->(delivered) { approval[:allowed] = false }
    end

    it "sends every chunk when the approval holds, with the original response headers" do
      status, headers, body = rack_response(action)

      delivered = []
      body.each { |chunk| delivered << chunk }
      body.close

      expect(status).to be 200
      expect(headers).to include(
        "content-type" => "application/octet-stream; charset=utf-8",
        "x-download-id" => "42"
      )
      expect(headers).not_to have_key("content-length")
      # The trailer fields are announced up front, before it is known whether the stream will
      # abort. A complete stream simply sends no trailers.
      expect(headers["trailer"]).to eq "x-stream-aborted, x-stream-abort-reason, x-stream-chunks-sent"
      expect(delivered).to eq chunks
      expect(created.last.chunks_sent).to eq chunks.size
      expect(created.last).not_to be_aborted
      expect(created.last.trailers).to eq({})
      expect(source.read).to eq chunks
      expect(source.close_count).to eq 1
    end

    it "aborts after the first chunk when the approval is withdrawn, and closes the source" do
      status, headers, body = rack_response(action)

      delivered = []
      error = nil
      begin
        body.each do |chunk|
          delivered << chunk
          # The business withdraws access after the client receives the first chunk.
          withdraw_after_first_chunk(approval).call(delivered)
        end
      rescue Hanami::Action::StreamAbortedError => exception
        error = exception
      ensure
        body.close
      end

      expect(status).to be 200
      expect(headers).to include(
        "x-download-id" => "42",
        # The response declares the fields that explain an abort, so a trailer-capable server can
        # forward them after the last chunk.
        "trailer" => "x-stream-aborted, x-stream-abort-reason, x-stream-chunks-sent"
      )
      expect(headers).not_to have_key("content-length")

      # Exactly the first chunk reached the client; the second was never handed to the server.
      expect(delivered).to eq ["row 0\n"]
      expect(error).to have_attributes(
        reason: "download access was revoked",
        chunks_sent: 1,
        grant_id: "export-42"
      )

      # The source was read no further than the withdrawn chunk, and is closed.
      expect(source.read).to eq ["row 0\n"]
      expect(source.close_count).to eq 1
      expect(created.last).to be_aborted
      expect(created.last).to be_closed
    end

    it "reports the abort in trailers, for a server that can forward them" do
      _status, _headers, body = rack_response(action)

      begin
        body.each do |chunk|
          withdraw_after_first_chunk(approval).call([chunk])
        end
      rescue Hanami::Action::StreamAbortedError
        # expected
      ensure
        body.close
      end

      expect(created.last.trailers).to eq(
        "x-stream-aborted" => "true",
        "x-stream-abort-reason" => "download access was revoked",
        "x-stream-chunks-sent" => "1"
      )
    end

    it "does not let a continuation use the grant that stopped authorizing the stream" do
      _status, _headers, body = rack_response(action)
      aborted = nil

      begin
        body.each { |chunk| aborted = chunk; withdraw_after_first_chunk(approval).call([chunk]) }
      rescue Hanami::Action::StreamAbortedError
        # expected
      ensure
        body.close
      end

      expect(aborted).to eq "row 0\n"
      expect {
        created.last.continue(grant: grant, chunks: ["row 1\n", "row 2\n"])
      }.to raise_error(Hanami::Action::GrantReusedError)
    end

    it "declares no content-length, so the abort trailers can follow the chunks" do
      _status, headers, body = rack_response(action)

      expect(headers).not_to have_key("content-length")
      expect(headers["trailer"]).to eq "x-stream-aborted, x-stream-abort-reason, x-stream-chunks-sent"
      body.close
    end

    it "resumes the remaining chunks through an independent entry with a fresh grant" do
      _status, _headers, body = rack_response(action)

      delivered = []
      begin
        body.each do |chunk|
          delivered << chunk
          withdraw_after_first_chunk(approval).call(delivered)
        end
      rescue Hanami::Action::StreamAbortedError
        # expected
      ensure
        body.close
      end

      remaining = ["row 1\n", "row 2\n"]
      continuation = created.last.continue(
        grant: Hanami::Action::Stream::Grant.new(id: "export-42-resume") { true },
        chunks: remaining
      )

      resumed = []
      continuation.each { |chunk| resumed << chunk }

      expect(delivered).to eq ["row 0\n"]
      expect(resumed).to eq remaining
      expect(continuation.chunks_sent).to eq 2
      expect(continuation).not_to be_aborted
    end
  end
end
