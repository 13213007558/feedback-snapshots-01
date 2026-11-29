# frozen-string-literal: true

require_relative '../../spec_helper'

describe 'Rack::Test::UploadedFile share-safe io records' do
  # Larger than a single read so a mid-stream failure leaves a non-zero
  # read position. ~195K across several internal 16K chunks.
  def write_tempfile
    file = Tempfile.new('rack-test-io-record')
    3.times { file.write(('a'..'z').to_a.join * 2500) }
    file.flush
    file
  end

  # A buffer that accepts the first chunk then raises, simulating a failure
  # while the multipart body is being assembled.
  def failing_buffer
    buffer = +''
    calls = 0
    buffer.define_singleton_method(:<<) do |chunk|
      calls += 1
      raise IOError, 'append failed midway' if calls > 1

      concat(chunk)
    end
    buffer
  end

  it 'keeps no record unless io_record is enabled' do
    file = write_tempfile
    uploaded = Rack::Test::UploadedFile.new(file.path)

    uploaded.io_record?.must_equal false
    uploaded.io_record.must_be_nil

    uploaded.append_to(+'')

    uploaded.io_record.must_be_nil
  end

  it 'records a mid-stream failure then allows the same IO to be reused' do
    source = write_tempfile
    uploaded = Rack::Test::UploadedFile.new(source.path, 'text/plain', false, io_record: true)
    record = uploaded.io_record

    record.identifier.must_match(/\Afixture-\d+\z/)
    record.identifier.wont_include('/')

    proc { uploaded.append_to(failing_buffer) }.must_raise IOError

    record.attempts.must_equal 1
    record.failures.must_equal 1
    record.failure.must_equal :append_failed
    record.failure_position.wont_be_nil
    record.failure_position.wont_equal 0
    record.recovered_position.must_equal 0
    record.reusable?.must_equal true
    uploaded.pos.must_equal 0

    # The same IO object must replay the full content from the start.
    replay = +''
    uploaded.append_to(replay)

    replay.bytesize.must_equal File.size(source.path)
    record.attempts.must_equal 2
    record.failures.must_equal 1
    record.failure.must_equal :none
    record.reusable?.must_equal true
    uploaded.pos.must_equal 0
  end

  it 'supports repeated healthy reuse of a fixture' do
    source = write_tempfile
    uploaded = Rack::Test::UploadedFile.new(source.path, 'text/plain', false, io_record: true)

    first = +''
    second = +''
    uploaded.append_to(first)
    uploaded.append_to(second)

    first.bytesize.must_equal File.size(source.path)
    second.bytesize.must_equal File.size(source.path)

    record = uploaded.io_record
    record.attempts.must_equal 2
    record.failures.must_equal 0
    record.failure.must_equal :none
    record.reusable?.must_equal true
    record.recovered_position.must_equal 0
  end

  it 'marks a closed IO as non-reusable and keeps the failure classification' do
    source = write_tempfile
    uploaded = Rack::Test::UploadedFile.new(source.path, 'text/plain', false, io_record: true)
    uploaded.tempfile.close

    proc { uploaded.append_to(+'') }.must_raise IOError

    record = uploaded.io_record
    record.failure.must_equal :io_closed
    record.reusable?.must_equal false
    record.recovered_position.must_be_nil
  end

  it 'reduces the ticket record to an anonymous identifier and failure only' do
    first_source = write_tempfile
    second_source = write_tempfile

    failed = Rack::Test::UploadedFile.new(first_source.path, io_record: true)
    healthy = Rack::Test::UploadedFile.new(second_source.path, io_record: true)

    proc { failed.append_to(failing_buffer) }.must_raise IOError
    healthy.append_to(+'')

    failed_ticket = failed.io_record.to_ticket
    healthy_ticket = healthy.io_record.to_ticket

    failed_ticket.keys.sort.must_equal %i[failure fixture]
    healthy_ticket.keys.sort.must_equal %i[failure fixture]
    failed_ticket[:failure].must_equal :append_failed
    healthy_ticket[:failure].must_equal :none

    rendered = [failed_ticket, healthy_ticket].inspect
    rendered.wont_include(first_source.path)
    rendered.wont_include(second_source.path)
    rendered.wont_include('rack-test-io-record')
  end
end
