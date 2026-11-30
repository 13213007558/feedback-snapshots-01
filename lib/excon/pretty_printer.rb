# frozen_string_literal: true
module Excon
  class PrettyPrinter
    # Sentinel for the default keyword: header logging is not switched on,
    # so PrettyPrinter prints :headers exactly as it receives them (the
    # EXCON_DEBUG / error-output behavior).
    UNFILTERED_HEADERS = Object.new

    # When +logged_headers+ is passed, the :headers hash is run through
    # Utils.filter_headers before printing: names are lowercased, values are
    # arrays and only the allowed names remain (nil allows every header).
    # When the argument is omitted (UNFILTERED_HEADERS), headers are untouched.
    def self.pp(io, datum, indent=0, logged_headers: UNFILTERED_HEADERS)
      datum = datum.dup

      # reduce duplication/noise of output
      unless datum.is_a?(Excon::Headers)
        datum.delete(:connection)
        datum.delete(:stack)

        datum = Utils.redact(datum)
      end

      # request/response :headers may be an Excon::Headers (a Hash subclass);
      # filter_headers returns a plain hash, so the original is not mutated
      unless logged_headers.equal?(UNFILTERED_HEADERS)
        datum[:headers] = Utils.filter_headers(datum[:headers], logged_headers) if datum[:headers].is_a?(Hash)
      end

      indent += 2
      max_key_length = datum.keys.map {|key| key.inspect.length}.max
      datum.keys.sort_by {|key| key.to_s}.each do |key|
        value = datum[key]
        io.write("#{' ' * indent}#{key.inspect.ljust(max_key_length)} => ")
        case value
        when Array
          io.puts("[")
          value.each do |v|
            io.puts("#{' ' * indent}  #{v.inspect}")
          end
          io.write("#{' ' * indent}]")
        when Hash
          io.puts("{")
          self.pp(io, value, indent)
          io.write("#{' ' * indent}}")
        else
          io.write("#{value.inspect}")
        end
        io.puts
      end
      indent -= 2
    end
  end
end
