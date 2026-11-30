require 'spec_helper'

RSpec.describe 'multipart manifest' do
  let(:boundary) { '------------------------manifestboundary' }

  before do
    allow(HTTParty::Request::MultipartBoundary).to receive(:generate).and_return(boundary)
  end

  # Short input stream without a rewind interface (no rewind/size/stat).
  let(:short_stream_class) do
    Class.new do
      attr_reader :path, :read_count

      def initialize(path, chunks)
        @path = path
        @chunks = chunks
        @read_count = 0
      end

      def read(length = nil)
        @read_count += 1
        chunk = next_chunk
        return chunk if chunk.nil? || length

        # IO-like read(nil): drain everything that is left.
        [chunk, *read_remaining].join
      end

      private

      def read_remaining
        chunks = []
        while (chunk = next_chunk)
          chunks << chunk
        end
        chunks
      end

      def next_chunk
        chunk = @chunks.shift
        raise IOError, 'read failed halfway' if chunk == :fail
        chunk
      end
    end
  end

  def new_stream(chunks, path = 'upload.gif')
    short_stream_class.new(path, chunks)
  end

  # Fresh params (and fresh streams) for every encoded body.
  def build_params
    {
      'tags' => %w[alpha beta],
      'upload' => new_stream(['GIF89a-body'])
    }
  end

  def build_failing_params
    {
      'note' => 'hello',
      'first' => new_stream(['AAAA'], 'one.gif'),
      'second' => new_stream(['BBBB', 'CCCC', :fail], 'two.gif'),
      'after' => 'tail'
    }
  end

  def manifest_states(manifest)
    manifest.entries.map(&:state)
  end

  describe 'in-memory (normal) encoding' do
    it 'records every encoded part, distinguishing duplicate field names by part' do
      body = HTTParty::Request::Body.new(build_params, multipart_manifest: true)
      observed = body.call
      manifest = body.multipart_manifest

      expect(manifest.entries.size).to eq(3)
      expect(manifest.entries.map(&:index)).to eq([0, 1, 2])
      expect(manifest.entries.map(&:kind)).to eq([:field, :field, :file])
      expect(manifest_states(manifest)).to eq([:sent, :sent, :sent])
      expect(manifest).to be_complete

      expect(manifest.entries[0].bytes).to eq('alpha'.bytesize)
      expect(manifest.entries[1].bytes).to eq('beta'.bytesize)
      expect(manifest.entries[2].bytes).to eq('GIF89a-body'.bytesize)
      expect(manifest.entries[2].content_type).to eq('image/gif')

      # The receiver-observed bytes carry the same parts the manifest lists.
      expect(observed).to include('name="tags[]"')
      expect(observed.scan('name="tags[]"').size).to eq(2)
      expect(observed).to include('GIF89a-body')
    end

    it 'keeps no field names, values, file names, paths, or stream objects' do
      body = HTTParty::Request::Body.new(build_params, multipart_manifest: true)
      body.call
      public_view = body.multipart_manifest.to_h.inspect

      expect(public_view).not_to include('tags')
      expect(public_view).not_to include('alpha')
      expect(public_view).not_to include('beta')
      expect(public_view).not_to include('upload')
      expect(public_view).not_to include('upload.gif')
      expect(public_view).not_to include('GIF89a-body')
      expect(public_view).not_to include('ShortReadStream')
    end
  end

  describe 'streaming encoding' do
    it 'produces the same bytes and the same manifest as in-memory encoding' do
      memory_body = HTTParty::Request::Body.new(build_params, multipart_manifest: true)
      memory_bytes = memory_body.call
      memory_manifest = memory_body.multipart_manifest

      streaming_body = HTTParty::Request::Body.new(build_params, multipart_manifest: true)
      streamed_bytes = streaming_body.to_stream.read
      streaming_manifest = streaming_body.multipart_manifest

      expect(streamed_bytes).to eq(memory_bytes)
      expect(streaming_manifest.to_h).to eq(memory_manifest.to_h)
    end

    it 'never consumes a non-rewindable stream just to gather auxiliary info' do
      stream_source = new_stream(['GIF89a-body'])
      body = HTTParty::Request::Body.new({ 'upload' => stream_source }, multipart_manifest: true)
      stream = body.to_stream

      expect(stream.size).to be_nil # unknown, instead of reading the stream
      expect(stream_source.read_count).to eq(0)

      streamed = stream.read
      expect(streamed).to include('GIF89a-body')
      # one read per chunk plus the final nil read; nothing was re-read
      expect(stream_source.read_count).to eq(2)
      expect(body.multipart_manifest.entries.map(&:state)).to eq([:sent])
    end
  end

  describe 'second file failing midway' do
    it 'marks which parts were not sent and matches the bytes the receiver observed' do
      reference_params = build_failing_params
      reference_params['second'] = new_stream(['BBBB', 'CCCC'], 'two.gif')
      reference_bytes = HTTParty::Request::Body.new(reference_params).call

      body = HTTParty::Request::Body.new(build_failing_params, multipart_manifest: true)
      stream = body.to_stream

      observed = ''.b
      expect {
        while (chunk = stream.read(16))
          observed << chunk
        end
      }.to raise_error(IOError, 'read failed halfway')

      manifest = body.multipart_manifest
      expect(manifest_states(manifest)).to eq([:sent, :sent, :failed, :pending])
      expect(manifest).not_to be_complete
      expect(manifest.unsent_entries.map(&:index)).to eq([2, 3])
      expect(manifest.entries[2].bytes).to eq('BBBBCCCC'.bytesize)
      expect(manifest.entries[3].bytes).to be_nil

      # The receiver only saw a prefix of the full body: the parts sent
      # before the failure, never the trailing field.
      expect(reference_bytes).to start_with(observed)
      expect(observed.bytesize).to be < reference_bytes.bytesize
      expect(observed).to include('hello')
      expect(observed).to include('AAAA')
      expect(observed).not_to include('tail')
    end
  end

  describe 'when disabled (default)' do
    it 'needs no extra configuration and records nothing' do
      body = HTTParty::Request::Body.new(build_params)
      expect(body.multipart_manifest).to be_nil
      expect { body.call }.not_to raise_error

      stream_body = HTTParty::Request::Body.new(build_params)
      expect(stream_body.to_stream.read).to include('GIF89a-body')
      expect(stream_body.multipart_manifest).to be_nil
    end
  end

  describe 'through HTTParty request' do
    include WebMock::API

    let(:file) { File.open('spec/fixtures/tiny.gif', 'rb') }
    after { file.close }

    it 'is exposed on the request when enabled' do
      stub_request(:post, 'http://www.example.com/upload')
      response = HTTParty.post(
        'http://www.example.com/upload',
        body: { 'name' => 'n', 'avatar' => file },
        multipart_manifest: true
      )

      manifest = response.request.multipart_manifest
      expect(manifest).to be_complete
      expect(manifest.entries.map(&:kind)).to eq([:field, :file])
      expect(manifest.entries[1].content_type).to eq('image/gif')
    end

    it 'is nil by default' do
      stub_request(:post, 'http://www.example.com/upload')
      response = HTTParty.post(
        'http://www.example.com/upload',
        body: { 'name' => 'n', 'avatar' => file }
      )

      expect(response.request.multipart_manifest).to be_nil
    end
  end
end
