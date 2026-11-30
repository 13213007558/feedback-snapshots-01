# frozen_string_literal: true

require 'spec_helper'
require 'stringio'
require 'zlib'

# Local, in-process stand-ins for the parts of Net::HTTP that HTTParty drives.
# No socket or external service is involved: the fake connection exposes the
# same request/finish lifecycle and the fake responses yield already
# decompressed fragments, exactly like Net::HTTP does once @decode_content is
# on. This lets the limit be measured on inflated data while the wire stays
# small. Everything lives in a dedicated module to avoid top-level constant
# collisions when the whole spec directory is loaded together.
module ResponseSizeLimitFakes
  class PlainFakeResponse < Net::HTTPOK
    attr_reader :chunks_yielded

    def initialize(fragments, content_type: 'text/plain')
      super('1.1', 200, 'OK')
      @fragments = fragments
      @chunks_yielded = 0
      @full_body = fragments.join
      self['content-type'] = content_type
      self.body = @full_body
    end

    def read_body(dest = nil)
      return @full_body unless block_given?

      @fragments.each do |chunk|
        yield chunk
        @chunks_yielded += 1
      end
    end
  end

  class GzipFakeResponse < Net::HTTPOK
    attr_reader :wire_bytesize, :chunks_yielded

    def initialize(inflated, read_size: 16)
      super('1.1', 200, 'OK')
      @inflated = inflated
      @read_size = read_size
      @chunks_yielded = 0
      io = StringIO.new
      Zlib::GzipWriter.wrap(io) { |gzip| gzip.write(inflated) }
      @wire = io.string.b
      @wire_bytesize = @wire.bytesize
      @full_body = inflated
      self['content-type'] = 'text/plain'
      self['content-encoding'] = 'gzip'
      self.body = inflated
    end

    def read_body(dest = nil)
      delete('content-encoding')
      return @full_body unless block_given?

      Zlib::GzipReader.wrap(StringIO.new(@wire)) do |gzip|
        until gzip.eof?
          yield gzip.read(@read_size)
          @chunks_yielded += 1
        end
      end
    end
  end

  class FakeServer
    attr_reader :connections

    def initialize(&response_builder)
      @response_builder = response_builder
      @connections = []
    end

    def adapter
      ->(uri, options) { FakeHTTP.new(self) }
    end

    def build_response
      @response_builder.call
    end

    def track(connection)
      @connections << connection
    end
  end

  class FakeHTTP
    attr_reader :finished

    def initialize(server)
      @server = server
      @finished = false
    end

    def finished?
      @finished
    end

    def request(raw_request, body = nil)
      @server.track(self)
      begin
        response = @server.build_response
        yield response if block_given?
        response
      ensure
        @finished = true
      end
    end
  end
end

RSpec.describe 'HTTParty max_response_size' do

  let(:data) { 'abcdefghij' } # exactly ten standard bytes
  let(:fragments) { %w[ab cd ef gh ij] }

  describe HTTParty::ResponseSizeGuard do
    let(:response) { Net::HTTPOK.new('1.1', 200, 'OK') }

    it 'is disabled and counts nothing when no limit is given' do
      guard = described_class.new(nil)
      expect(guard.enabled?).to be(false)
      guard.record!('a' * 10_000, response)
      expect(guard.received).to eq(0)
    end

    it 'accumulates delivered bytes up to the ceiling' do
      guard = described_class.new(10)
      expect(guard.record!('abcde', response)).to eq(5)
      expect(guard.record!('fghij', response)).to eq(10)
      expect(guard.received).to eq(10)
    end

    it 'raises before accepting a fragment that would cross the ceiling' do
      guard = described_class.new(5)
      guard.record!('ab', response)
      expect { guard.record!('cdef', response) }.to raise_error(HTTParty::ResponseTooLarge) do |error|
        expect(error.limit).to eq(5)
        expect(error.received).to eq(6)
        expect(error.response).to be(response)
      end
      expect(guard.received).to eq(2)
    end
  end

  describe 'immediate (whole-body) read' do
    it 'delivers the full body when it fits the limit' do
      server = ResponseSizeLimitFakes::FakeServer.new { ResponseSizeLimitFakes::PlainFakeResponse.new([data]) }
      result = HTTParty.get('http://collector.test/', connection_adapter: server.adapter, max_response_size: 10)
      expect(result.body).to eq(data)
      expect(result.body.bytesize).to eq(10)
      expect(server.connections).to all(be_finished)
    end

    it 'raises ResponseTooLarge and closes the connection for an oversized body' do
      server = ResponseSizeLimitFakes::FakeServer.new { ResponseSizeLimitFakes::PlainFakeResponse.new([data]) }
      expect {
        HTTParty.get('http://collector.test/', connection_adapter: server.adapter, max_response_size: 5)
      }.to raise_error(HTTParty::ResponseTooLarge) do |error|
        expect(error.limit).to eq(5)
        expect(error.received).to eq(10)
        expect(error.response).to be_a(Net::HTTPOK)
      end
      expect(server.connections).to all(be_finished)
    end

    it 'counts decompressed rather than on-the-wire bytes for a gzip body' do
      inflated = 'a' * 200
      wire_size = ResponseSizeLimitFakes::GzipFakeResponse.new(inflated).wire_bytesize
      expect(wire_size).to be < 50 # the compressed response would otherwise fit
      server = ResponseSizeLimitFakes::FakeServer.new { ResponseSizeLimitFakes::GzipFakeResponse.new(inflated) }

      expect {
        HTTParty.get('http://collector.test/', connection_adapter: server.adapter, max_response_size: 50)
      }.to raise_error(HTTParty::ResponseTooLarge) do |error|
        expect(error.received).to eq(200)
        expect(error.received).not_to eq(wire_size)
      end
      expect(server.connections).to all(be_finished)
    end
  end

  describe 'block (multi-segment) read' do
    it 'delivers every fragment while the running total stays within the limit' do
      server = ResponseSizeLimitFakes::FakeServer.new { ResponseSizeLimitFakes::PlainFakeResponse.new(fragments) }
      delivered = +''
      result = HTTParty.get('http://collector.test/', connection_adapter: server.adapter, max_response_size: 10) do |fragment|
        delivered << fragment
      end

      expect(delivered).to eq(data)
      expect(delivered.bytesize).to eq(10)
      expect(server.connections.first).to be_finished
      expect(result.parsed_response).to eq(data)
    end

    it 'stops before the offending fragment and leaves the response closeable' do
      server = ResponseSizeLimitFakes::FakeServer.new { ResponseSizeLimitFakes::PlainFakeResponse.new(fragments) }
      delivered = +''

      expect {
        HTTParty.get('http://collector.test/', connection_adapter: server.adapter, max_response_size: 5, stream_body: true) do |fragment|
          delivered << fragment
        end
      }.to raise_error(HTTParty::ResponseTooLarge) do |error|
        expect(error.limit).to eq(5)
        expect(error.received).to eq(6)
        expect(error.response.chunks_yielded).to eq(2)
      end

      expect(delivered).to eq('abcd')
      expect(delivered.bytesize).to eq(4)
      expect(server.connections).to all(be_finished)
    end

    it 'accepts a final fragment that lands exactly on the limit' do
      server = ResponseSizeLimitFakes::FakeServer.new { ResponseSizeLimitFakes::PlainFakeResponse.new(fragments) }
      delivered = +''
      HTTParty.get('http://collector.test/', connection_adapter: server.adapter, max_response_size: 10, stream_body: true) do |fragment|
        delivered << fragment
      end
      expect(delivered.bytesize).to eq(10)
    end

    it 'measures inflated gzip fragments even though the wire response is small' do
      inflated = 'a' * 200
      wire_size = ResponseSizeLimitFakes::GzipFakeResponse.new(inflated).wire_bytesize
      server = ResponseSizeLimitFakes::FakeServer.new { ResponseSizeLimitFakes::GzipFakeResponse.new(inflated, read_size: 16) }
      delivered = +''

      expect {
        HTTParty.get('http://collector.test/', connection_adapter: server.adapter, max_response_size: 50) do |fragment|
          delivered << fragment
        end
      }.to raise_error(HTTParty::ResponseTooLarge) { |error| expect(error.received).to eq(64) }

      expect(delivered.bytesize).to be <= 50
      expect(delivered.bytesize).not_to eq(wire_size)
      expect(server.connections).to all(be_finished)
    end
  end

  describe 'after an oversized response is closed' do
    it 'lets the next call succeed on a fresh connection' do
      server = ResponseSizeLimitFakes::FakeServer.new { ResponseSizeLimitFakes::PlainFakeResponse.new([data]) }

      expect {
        HTTParty.get('http://collector.test/', connection_adapter: server.adapter, max_response_size: 3)
      }.to raise_error(HTTParty::ResponseTooLarge)

      follow_up = HTTParty.get('http://collector.test/', connection_adapter: server.adapter, max_response_size: 10)
      expect(follow_up.body).to eq(data)
      expect(server.connections.size).to eq(2)
      expect(server.connections).to all(be_finished)
    end

    it 'raises the limit error rather than a common network error' do
      server = ResponseSizeLimitFakes::FakeServer.new { ResponseSizeLimitFakes::PlainFakeResponse.new([data]) }
      raise_error_class = nil
      begin
        HTTParty.get('http://collector.test/', connection_adapter: server.adapter, max_response_size: 1)
      rescue HTTParty::ResponseTooLarge => e
        raise_error_class = e.class
      end
      expect(raise_error_class).to eq(HTTParty::ResponseTooLarge)
      expect(HTTParty::COMMON_NETWORK_ERRORS).not_to include(raise_error_class)
    end
  end

  describe 'class-level default' do
    let(:collector) do
      Class.new do
        include HTTParty
        max_response_size 5
      end
    end

    it 'applies the default and allows a per-request override' do
      server = ResponseSizeLimitFakes::FakeServer.new { ResponseSizeLimitFakes::PlainFakeResponse.new([data]) }
      expect {
        collector.get('http://collector.test/', connection_adapter: server.adapter)
      }.to raise_error(HTTParty::ResponseTooLarge)

      ok_server = ResponseSizeLimitFakes::FakeServer.new { ResponseSizeLimitFakes::PlainFakeResponse.new([data]) }
      result = collector.get('http://collector.test/', connection_adapter: ok_server.adapter, max_response_size: 10)
      expect(result.body).to eq(data)
    end

    it 'rejects a non-integer limit' do
      expect { Class.new { include HTTParty; max_response_size(1024.5) } }
        .to raise_error(ArgumentError, /max_response_size/)
    end
  end
end
