require 'spec_helper'

# A collector talks to a main site and its approved file mirror. Each
# destination carries its own application headers and client options,
# reselected for the address every request is actually sent to, while
# class-level defaults and per-call options still combine with them.
RSpec.describe 'per-destination headers and client options' do
  # Stands in for Net::HTTP: serves queued responses in order and keeps
  # every raw request it receives for later inspection.
  class FakeHttpClient
    attr_reader :requests

    def initialize(responses)
      @responses = responses
      @requests = []
    end

    def request(raw_request)
      @requests << raw_request
      @responses.shift || raise("unexpected request: #{raw_request.path}")
    end
  end

  def build_http_response(response_class, code, message, headers = {}, body = nil)
    response = response_class.new('1.1', code, message)
    header = {}
    headers.each { |name, value| header[name.downcase] = [value] }
    response.instance_variable_set(:@header, header)
    response.instance_variable_set(:@body, body)
    response.instance_variable_set(:@read, true)
    response
  end

  def redirect_to(location)
    build_http_response(Net::HTTPFound, 302, 'Found', 'Location' => location)
  end

  def ok_response
    build_http_response(Net::HTTPOK, 200, 'OK', { 'Content-Type' => 'application/json' }, '{}')
  end

  let(:responses) { [] }
  let(:http_client) { FakeHttpClient.new(responses) }
  let(:adapter_calls) { [] }

  let(:connection_adapter) do
    calls = adapter_calls
    client = http_client
    lambda do |uri, options|
      calls << {
        uri: uri.to_s,
        timeout: options[:timeout],
        open_timeout: options[:open_timeout]
      }
      client
    end
  end

  let(:collector) do
    adapter = connection_adapter
    Class.new do
      include HTTParty

      headers 'Accept' => 'application/json'
      default_timeout 5
      open_timeout 3
      connection_adapter adapter

      destination 'https://api.example.com',
                  headers: { 'Authorization' => 'Bearer main-token' },
                  timeout: 10
      destination 'https://files.example.com',
                  headers: { 'Authorization' => 'Bearer mirror-token' },
                  timeout: 60
    end
  end

  def sent_headers
    http_client.requests.map { |request| request.to_hash }
  end

  it 'reselects headers and options for each address across redirects' do
    responses.push(
      redirect_to('https://api.example.com/hop'),
      redirect_to('https://files.example.com/file'),
      ok_response
    )

    collector.get('https://api.example.com/start', headers: { 'X-Request-Id' => 'req-1' })

    expect(adapter_calls.map { |call| call[:uri] }).to eq([
      'https://api.example.com/start',
      'https://api.example.com/hop',
      'https://files.example.com/file'
    ])
    expect(adapter_calls.map { |call| call[:timeout] }).to eq([10, 10, 60])
    expect(adapter_calls.map { |call| call[:open_timeout] }).to eq([3, 3, 3])

    headers = sent_headers
    expect(headers.size).to eq(3)

    # Main site: its own token plus class-level and per-call headers.
    expect(headers[0]['authorization']).to eq(['Bearer main-token'])
    expect(headers[0]['accept']).to eq(['application/json'])
    expect(headers[0]['x-request-id']).to eq(['req-1'])

    # Same-origin hop keeps the main site's configuration.
    expect(headers[1]['authorization']).to eq(['Bearer main-token'])

    # Mirror: the mirror token replaces the main one; defaults still apply.
    expect(headers[2]['authorization']).to eq(['Bearer mirror-token'])
    expect(headers[2]['accept']).to eq(['application/json'])
  end

  it 'restores the previous destination configuration when redirecting back' do
    responses.push(
      redirect_to('https://files.example.com/file'),
      redirect_to('https://api.example.com/back'),
      ok_response
    )

    collector.get('https://api.example.com/start')

    expect(sent_headers.map { |headers| headers['authorization'] }).to eq([
      ['Bearer main-token'],
      ['Bearer mirror-token'],
      ['Bearer main-token']
    ])
    expect(adapter_calls.map { |call| call[:timeout] }).to eq([10, 60, 10])
  end

  it 'uses the mirror configuration for a direct request' do
    responses.push(ok_response)

    collector.get('https://files.example.com/file')

    expect(sent_headers.last['authorization']).to eq(['Bearer mirror-token'])
    expect(sent_headers.last['accept']).to eq(['application/json'])
    expect(adapter_calls.last[:timeout]).to eq(60)
    expect(adapter_calls.last[:open_timeout]).to eq(3)
  end

  it 'lets a single call override destination and class-level settings' do
    responses.push(ok_response)

    collector.get('https://files.example.com/file', headers: { 'Accept' => 'text/csv' }, timeout: 120)

    expect(sent_headers.last['accept']).to eq(['text/csv'])
    expect(sent_headers.last['authorization']).to eq(['Bearer mirror-token'])
    expect(adapter_calls.last[:timeout]).to eq(120)
  end

  it 'falls back to class-level defaults for unconfigured destinations' do
    responses.push(ok_response)

    collector.get('https://other.example.com/landing')

    expect(sent_headers.last['accept']).to eq(['application/json'])
    expect(sent_headers.last['authorization']).to be_nil
    expect(adapter_calls.last[:timeout]).to eq(5)
  end
end
