# frozen_string_literal: true

require_relative 'test_helper'

class PrettyPrinterTest < Minitest::Test
  def print_datum(datum, **options)
    io = StringIO.new
    if options.empty?
      Excon::PrettyPrinter.pp(io, datum)
    else
      Excon::PrettyPrinter.pp(io, datum, **options)
    end
    io.string
  end

  def test_without_logged_headers_prints_headers_as_given
    datum = { headers: { 'Content-Type' => 'text/plain' }, path: '/' }

    output = print_datum(datum)

    assert_includes output, '"Content-Type" => "text/plain"'
    refute_includes output, '"content-type"'
  end

  def test_with_logged_headers_filters_lowercases_and_arrays_values
    datum = {
      headers: {
        'Content-Type' => 'text/plain',
        'X-Request-Id' => ['a', 'b'],
        'Authorization' => 'Bearer token'
      }
    }

    output = print_datum(datum, logged_headers: ['Content-Type', 'X-Request-Id'])

    assert_includes output, '"content-type"'
    assert_includes output, '"x-request-id"'
    assert_includes output, '"a"'
    assert_includes output, '"b"'
    refute_includes output, 'Authorization'
    refute_includes output, 'Bearer token'
  end

  def test_nil_logged_headers_keeps_all_but_normalizes
    datum = { headers: { 'MixedCase' => 'value' } }

    output = print_datum(datum, logged_headers: nil)

    assert_includes output, '"mixedcase" => ['
    assert_includes output, '"value"'
  end

  def test_filtering_handles_excon_headers_without_mutating_them
    headers = Excon::Headers.new
    headers['X-Request-Id'] = ['a', 'b']
    datum = { headers: headers }

    output = print_datum(datum, logged_headers: ['X-Request-Id'])

    assert_includes output, '"x-request-id"'
    assert_equal ['X-Request-Id'], headers.keys
  end
end
