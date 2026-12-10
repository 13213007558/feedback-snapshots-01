# -*- encoding: utf-8; frozen_string_literal: true -*-

require 'json'
require 'hexapdf/cli/command'
require 'hexapdf/content/auditor'

module HexaPDF
  module CLI

    # Audits the content streams of PDF pages into ordered drawing records.
    #
    # For every selected page the command lists the parsed operators together with their operands
    # and their attribution to the page and content stream segment. Operators without visible
    # output (like +q+, +Q+, +w+ or +n+) are included as well, together with a snapshot of the
    # graphics state after applying the operator.
    #
    # The text output is streamed record by record so that auditing a large page does not retain
    # all records in memory. Truncated or otherwise invalid drawing records produce a locatable
    # error naming the affected page and segment; records confirmed before the problem are already
    # printed. A damaged page does not prevent the other pages from being audited; the command
    # exits with status 1 if at least one page could not be audited completely.
    #
    # Use --format json for a structured report (which materializes all records of the selected
    # pages).
    class Audit < Command

      def initialize #:nodoc:
        super('audit', takes_commands: false)
        short_desc("Audit page content streams and drawing records")
        long_desc(<<~EOF)
          Audits the content streams of the selected pages and prints the ordered drawing
          records (operator, operands, page/segment attribution and optional graphics-state
          snapshot).

          Pages with a truncated or malformed drawing command are reported with a precise
          page/segment location and the records confirmed before the problem are still shown.
          Other pages are audited independently and are not affected by a damaged page.

          The default text output is streamed and therefore suitable for very large content
          streams. Use --format json for machine-readable output. The exit status is non-zero
          if any selected page has a content parse problem.
        EOF
        options.on("--pages PAGES", "-p", String,
                   "Pages to audit using the standard page specification (default: all pages)") do |pages|
          @pages_spec = pages
        end
        options.on("--[no-]state", "Include a graphics-state snapshot with every text record " \
                                   "(default: enabled)") do |state|
          @with_state = state
        end
        options.on("--format FORMAT", %i[text json],
                   "Output format: text (default, streamed) or json (structured)") do |format|
          @format = format
        end
        options.on("--password PASSWORD", "-P", String,
                   "The password for decryption. Use - for reading from standard input.") do |password|
          @password = password
        end

        @pages_spec = nil
        @with_state = nil
        @format = :text
        @password = nil
      end

      def execute(file) #:nodoc:
        with_document(file, password: @password) do |doc|
          count = doc.pages.count
          indexes = if @pages_spec
                      parse_pages_specification(@pages_spec, count).map(&:first)
                    else
                      (0...count).to_a
                    end

          if @format == :json
            audits = indexes.map do |index|
              page = doc.pages[index]
              with_state = @with_state.nil? ? false : @with_state
              HexaPDF::Content::Auditor.audit_page(page, page_index: index, state: with_state)
            end
            puts JSON.pretty_generate(audits.map(&:to_h))
            exit(1) if audits.any?(&:failed?)
          else
            failed = false
            indexes.each do |index|
              page = doc.pages[index]
              with_state = @with_state.nil? ? true : @with_state
              failed = true unless stream_text_audit(page, index, with_state)
            end
            exit(1) if failed
          end
        end
      end

      private

      # Streams the text audit for one page. Returns +true+ when the page was complete.
      def stream_text_audit(page, index, with_state)
        page_label = index + 1
        puts "page #{page_label} (#{page.oid},#{page.gen}): audit"
        record_count = 0
        HexaPDF::Content::Auditor.each_record(page, page_index: index, state: with_state) do |record|
          print_text_record(record, page_label)
          record_count += 1
        end
        puts "page #{page_label}: complete (#{record_count} drawing record(s))"
        true
      rescue HexaPDF::Content::ParseError => error
        puts "  ERROR: #{error.message}"
        puts "page #{page_label}: failed after #{record_count} confirmed drawing record(s)"
        false
      end

      def print_text_record(record, page_label)
        operands = record.operands.map { |operand| serialize_operand(operand) }.join(' ')
        line = "  [#{record.index.to_s.rjust(5)}] p#{page_label} " \
               "seg=#{record.segment_index.nil? ? '?' : record.segment_index + 1} " \
               "off=#{record.offset} #{record.operator}"
        line << " #{operands}" unless operands.empty?
        if record.state
          state = record.state
          line << "  {lw=#{state[:line_width]} cap=#{state[:line_cap]}(#{state[:line_cap_value]}) " \
                  "join=#{state[:line_join]}(#{state[:line_join_value]}) miter=#{state[:miter_limit]} " \
                  "ctm=#{state[:ctm].inspect} gobj=#{state[:graphics_object]}"
          line << " fill=#{state[:fill_color]&.fetch(:components).inspect}" if state[:fill_color]
          line << " stroke=#{state[:stroke_color]&.fetch(:components).inspect}" if state[:stroke_color]
          line << " dash=#{state[:dash_array].inspect}/#{state[:dash_phase]}}"
        end
        line << '  [UNKNOWN OPERATOR]' unless record.known
        puts line
      end

      def serialize_operand(operand)
        case operand
        when Symbol then "/#{operand}"
        when String then HexaPDF::Serializer.new.serialize(operand)
        when Array then "[#{operand.map { |item| serialize_operand(item) }.join(' ')}]"
        when Hash then "{#{operand.map { |key, value| "/#{key} #{serialize_operand(value)}" }.join(' ')}}"
        else operand.inspect
        end
      end

    end

  end
end
