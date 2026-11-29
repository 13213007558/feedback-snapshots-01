# frozen-string-literal: true

require_relative '../../spec_helper'

describe Rack::Test::IoRecord do
  it 'mints anonymous identifiers that never contain a path separator' do
    first = Rack::Test::IoRecord.next_identifier
    second = Rack::Test::IoRecord.next_identifier

    first.must_match(/\Afixture-\d+\z/)
    second.wont_equal first
    first.wont_include('/')
  end

  it 'exposes only the identifier and failure classification in the ticket payload' do
    record = Rack::Test::IoRecord.new('fixture-0042')
    stream = StringIO.new('abc')
    record.record(nil, stream, 0)

    record.to_ticket.must_equal(fixture: 'fixture-0042', failure: :none)
    record.to_ticket.keys.sort.must_equal %i[failure fixture]
  end

  it 'classifies an append failure and reports the captured read position' do
    record = Rack::Test::IoRecord.new
    stream = StringIO.new('a' * 40_000)
    stream.read(16_384)

    error = IOError.new('append failed midway')
    record.record(error, stream, 0, 16_384)

    record.failure.must_equal :append_failed
    record.failure_position.must_equal 16_384
    record.recovered_position.must_equal 0
    record.failures.must_equal 1
    record.attempts.must_equal 1
    record.reusable?.must_equal true
  end

  it 'marks a closed stream as non-reusable with an io_closed classification' do
    record = Rack::Test::IoRecord.new
    stream = Tempfile.new('io-record-closed')
    stream.write('data')
    stream.close

    record.record(IOError.new('closed stream'), stream, nil, nil)

    record.failure.must_equal :io_closed
    record.reusable?.must_equal false
    record.recovered_position.must_be_nil
  end

  it 'classifies a failure during the pre-read rewind separately' do
    record = Rack::Test::IoRecord.new
    stream = StringIO.new('abc')

    record.record(IOError.new('rewind failed'), stream, nil, nil, :rewind)

    record.failure.must_equal :rewind_failed
    record.reusable?.must_equal false
    record.recovered_position.must_be_nil
  end

  it 'resets the failure state after a later successful attempt' do
    record = Rack::Test::IoRecord.new
    stream = StringIO.new('abc')

    record.record(RuntimeError.new('boom'), stream, 0, 1)
    record.record(nil, stream, 0)

    record.failure.must_equal :none
    record.failure_position.must_be_nil
    record.failures.must_equal 1
    record.attempts.must_equal 2
    record.reusable?.must_equal true
  end

  it 'never includes paths, filenames, or bytes in the serialised record' do
    record = Rack::Test::IoRecord.new
    stream = StringIO.new('secret-bytes')
    record.record(IOError.new('/very/private/secret.txt leaked'), stream, 0, 5)

    rendered = record.to_h.inspect + record.to_ticket.inspect

    rendered.wont_include('/very/private')
    rendered.wont_include('secret.txt')
    rendered.wont_include('secret-bytes')
  end
end
