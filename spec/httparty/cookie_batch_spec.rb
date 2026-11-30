# frozen_string_literal: true

require 'spec_helper'

RSpec.describe HTTParty::CookieBatch do
  # A fake service that records the Cookie header of every request it
  # receives and answers with canned responses, including redirects that
  # carry Set-Cookie headers.
  class FakeCookieService
    attr_reader :log

    def initialize
      @log = []
      @mutex = Mutex.new
    end

    def connection
      Connection.new(self)
    end

    def record(path, cookie)
      @mutex.synchronize { @log << [path, cookie] }
    end

    def cookie_for(path)
      @mutex.synchronize { @log.assoc(path)&.last }
    end

    class Connection
      def initialize(service)
        @service = service
      end

      def request(raw_request)
        @service.record(raw_request.path, raw_request['cookie'])
        case raw_request.path
        when '/start_a' then redirect('/done_a', 'temp_a=alpha')
        when '/start_b' then redirect('/done_b', 'temp_b=bravo')
        else build_response(Net::HTTPOK, '200', 'OK')
        end
      end

      private

      def redirect(location, cookie)
        response = build_response(Net::HTTPFound, '302', 'Found')
        response['Location'] = location
        response['Set-Cookie'] = cookie
        response
      end

      def build_response(klass, code, message)
        response = klass.new('1.1', code, message)
        response.instance_variable_set(:@read, true)
        response.instance_variable_set(:@body, '')
        response
      end
    end
  end

  let(:service) { FakeCookieService.new }
  let(:client) do
    fake = service
    Class.new do
      include HTTParty
      base_uri 'http://fake.local'
      cookies token: 'default'
      connection_adapter proc { |_uri, _options| fake.connection }
    end
  end

  it 'requires a block' do
    expect { client.cookie_batch }.to raise_error(ArgumentError)
  end

  it "returns the block's value" do
    expect(client.cookie_batch { 42 }).to eq(42)
  end

  it 'sends only the default cookies outside a batch' do
    client.get('/plain')
    expect(service.cookie_for('/plain')).to eq('token=default')
  end

  it 'keeps temporary state from redirects inside the batch' do
    client.cookie_batch do
      client.get('/start_a')
      client.get('/probe')
    end
    expect(service.cookie_for('/done_a')).to eq('token=default; temp_a=alpha')
    expect(service.cookie_for('/probe')).to eq('token=default; temp_a=alpha')
  end

  it 'clears the temporary state when the batch ends' do
    client.cookie_batch { client.get('/start_a') }
    client.get('/after')
    expect(service.cookie_for('/after')).to eq('token=default')
  end

  it 'clears the temporary state when the block raises' do
    expect do
      client.cookie_batch do
        client.get('/start_a')
        raise 'boom'
      end
    end.to raise_error('boom')
    client.get('/after')
    expect(service.cookie_for('/after')).to eq('token=default')
  end

  it 'leaves the class-level default_cookies untouched' do
    client.cookie_batch { client.get('/start_a') }
    expect(client.default_cookies).to eq(token: 'default')
  end

  it 'isolates overlapping batches in different threads, ending one early' do
    a_ready = Queue.new
    b_finished = Queue.new

    thread_a = Thread.new do
      client.cookie_batch do
        client.get('/start_a')
        a_ready << true
        b_finished.pop
        client.get('/probe_a')
      end
    end

    thread_b = Thread.new do
      a_ready.pop
      client.cookie_batch do
        client.get('/start_b')
        client.get('/probe_b')
      end
      b_finished << true
    end

    [thread_a, thread_b].each(&:join)

    expect(service.cookie_for('/probe_a')).to eq('token=default; temp_a=alpha')
    expect(service.cookie_for('/probe_b')).to eq('token=default; temp_b=bravo')

    client.get('/after')
    expect(service.cookie_for('/after')).to eq('token=default')
    expect(client.default_cookies).to eq(token: 'default')
  end

  describe '#to_cookie_string' do
    it 'renders the captured cookies' do
      batch = described_class.new
      batch.add_cookies('temp=alpha')
      expect(batch.to_cookie_string).to eq('temp=alpha')
    end
  end
end
