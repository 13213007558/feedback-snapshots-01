# -*- coding: utf-8 -*-
# frozen_string_literal: false

require_relative "../helper"

# Inbound batches from two regions (US / EU). Both regions backfill an
# unfilled tax district with the same common value (GENERAL); the EU region
# additionally lets the sender write that value explicitly. Two source columns
# in each file normalize to the same header (:tax_district) but live at
# different positions per region.
#
# These tests prove, for every persisted value, the full transformation
# lineage: the original (unconverted) column, exactly which converters ran (and
# which were skipped and why), and the final value observable on the CSV::Row.
# They drive the real CSV entry points (header converter + field converter
# pipeline + CSV#shift) rather than reimplementing the behavior.
class TestCSVParseInboundLineage < Test::Unit::TestCase
  extend DifferentOFS

  # A single piece of evidence recorded by a real CSV converter.
  Run = Struct.new(:region, :line, :index, :header, :raw, :quoted,
                   :stage, :input, :output, :reason,
                   keyword_init: true) do
    def key
      [region, line, index]
    end
  end

  DEFAULT_DISTRICT = "GENERAL".freeze

  REGION_CONFIGS = {
    us: {
      default: DEFAULT_DISTRICT,
      allow_explicit_default: false,
      # Two different source headers normalize to the same target header.
      header_map: {
        "Ref ID"          => :ref_id,
        "Tax District"    => :tax_district,
        "Note"            => :note,
        "Origin District" => :tax_district,
      },
      tax_indices: [1, 3],
    },
    eu: {
      default: DEFAULT_DISTRICT,
      allow_explicit_default: true,
      header_map: {
        "Ref ID"      => :ref_id,
        "VAT Zone"    => :tax_district,
        "Sender Zone" => :tax_district,
        "Note"        => :note,
      },
      # Same canonical header as US, but the two tax columns occupy different
      # physical positions than in the US file.
      tax_indices: [1, 2],
    },
  }.freeze

  US_CSV = <<~CSV.freeze
    Ref ID,Tax District,Note,Origin District
    US-1,,"warehouse A
    floor 2",CA-9
    US-2,"",dock 7,TX-1
  CSV

  EU_CSV = <<~CSV.freeze
    Ref ID,VAT Zone,Sender Zone,Note
    EU-1,,GENERAL,"hub B
    line 9"
    EU-2,"",DE-3,dock 2
  CSV

  def setup
    super
    @trace = []
    @us_reader = build_reader(:us, US_CSV)
    @eu_reader = build_reader(:eu, EU_CSV)
  end

  # Build the real header converter and the two staged field converters for a
  # region. Every converter appends a Run to trace so the test can later audit
  # what actually executed.
  def build_converters(region_key, trace)
    config = REGION_CONFIGS.fetch(region_key)

    header_converter = lambda do |raw, info|
      normalized = config[:header_map].fetch(raw)
      trace << Run.new(region: region_key, line: info.line, index: info.index,
                       header: nil, raw: raw, quoted: info.quoted?,
                       stage: :header, input: raw, output: normalized,
                       reason: :normalize_header)
      normalized
    end

    # Converter 1 -- "resolve". Region/position aware. It may return a Symbol
    # (the already-final type), in which case CSV short-circuits the pipeline
    # and converter 2 never runs; or it may return a String that converter 2
    # receives as its input.
    resolve = lambda do |field, info|
      unless config[:tax_indices].include?(info.index)
        trace_run(trace, region_key, info, :resolve, field, field,
                  :not_a_tax_column)
        next field
      end

      if field.nil?
        # Unquoted, unfilled cell: CSV gives nil before converters. Resolve to
        # the final Symbol now, so materialize must not run.
        output = config[:default].to_sym
        trace_run(trace, region_key, info, :resolve, field, output,
                  :blank_unquoted_backfilled_to_default)
        next output
      elsif field == ""
        # Quoted, but empty text (""). Distinguishable from nil via quoted?.
        # Keep the common value as a String so the next converter still runs.
        output = config[:default]
        trace_run(trace, region_key, info, :resolve, field, output,
                  :quoted_empty_backfilled_kept_as_string)
        next output
      else
        reason =
          if field == config[:default] && config[:allow_explicit_default]
            :explicit_default_allowed
          else
            :explicit_value_passed_through
          end
        trace_run(trace, region_key, info, :resolve, field, field, reason)
        next field
      end
    end

    # Converter 2 -- "materialize". Only ever receives a String (when resolve
    # returned a String), proving it consumes the prior converter's result.
    materialize = lambda do |field, info|
      unless config[:tax_indices].include?(info.index)
        trace_run(trace, region_key, info, :materialize, field, field,
                  :not_a_tax_column)
        next field
      end
      output = field.to_sym
      trace_run(trace, region_key, info, :materialize, field, output,
                :symbolized_prior_converter_result)
      next output
    end

    [header_converter, [resolve, materialize]]
  end

  def trace_run(trace, region_key, info, stage, input, output, reason)
    trace << Run.new(region: region_key, line: info.line, index: info.index,
                     header: info.header, raw: input, quoted: info.quoted?,
                     stage: stage, input: input, output: output, reason: reason)
  end

  def build_reader(region_key, text)
    header_converter, field_converters = build_converters(region_key, @trace)
    CSV.new(StringIO.new(text),
            headers: true,
            header_converters: header_converter,
            converters: field_converters,
            unconverted_fields: true)
  end

  def runs_for(region, line, index, stage = nil)
    @trace.select do |run|
      run.region == region && run.line == line && run.index == index &&
        (stage.nil? || run.stage == stage)
    end
  end

  def header_runs_for(region)
    @trace.select { |run| run.region == region && run.stage == :header }
           .sort_by(&:index)
  end

  # Read both readers one row at a time, interleaved in the same process, with
  # ordinary multiline notes between the reads.
  def interleave_rows
    us_first  = @us_reader.shift
    eu_first  = @eu_reader.shift
    # A plain note containing a newline, unrelated to either reader.
    @handover_note = "handover between regions:\nUS then EU".freeze
    us_second = @us_reader.shift
    eu_second = @eu_reader.shift
    [us_first, us_second, eu_first, eu_second]
  end

  def test_header_converter_normalizes_two_columns_to_one_header
    interleave_rows

    us_header_inputs = header_runs_for(:us)
    eu_header_inputs = header_runs_for(:eu)

    assert_equal([:ref_id, :tax_district, :note, :tax_district],
                 us_header_inputs.map(&:output))
    assert_equal([:ref_id, :tax_district, :tax_district, :note],
                 eu_header_inputs.map(&:output))

    # The header evidence retains the original source headers and positions.
    assert_equal(["Ref ID", "Tax District", "Note", "Origin District"],
                 us_header_inputs.map(&:input))
    assert_equal([0, 1, 2, 3], us_header_inputs.map(&:index))
  end

  def test_unconverted_fields_preserve_the_three_raw_forms
    us_first, us_second, eu_first, _eu_second = interleave_rows

    # nil (unquoted blank), "" (quoted empty text), and an explicit string.
    assert_equal(["US-1", nil, "warehouse A\nfloor 2", "CA-9"],
                 us_first.unconverted_fields)
    assert_equal(["US-2", "", "dock 7", "TX-1"],
                 us_second.unconverted_fields)
    # EU explicit default survives as the literal string the sender wrote.
    assert_equal(["EU-1", nil, "GENERAL", "hub B\nline 9"],
                 eu_first.unconverted_fields)
  end

  def test_blank_unquoted_resolves_final_type_and_short_circuits
    us_first, = interleave_rows

    # US line 2, tax column 1: raw nil.
    assert_nil(us_first.unconverted_fields[1])

    resolve = runs_for(:us, 2, 1, :resolve)
    materialize = runs_for(:us, 2, 1, :materialize)

    assert_equal(1, resolve.size)
    assert_equal(:blank_unquoted_backfilled_to_default, resolve.first.reason)
    assert_nil(resolve.first.input)
    assert_equal(:GENERAL, resolve.first.output)
    # Converter 2 never ran because converter 1 already produced a Symbol.
    assert_empty(materialize)
    assert_equal(:GENERAL, us_first.field(1))
  end

  def test_quoted_empty_text_chains_both_converters
    _us_first, us_second, = interleave_rows

    assert_equal("", us_second.unconverted_fields[1])
    assert_equal(true, runs_for(:us, 3, 1).first.quoted)

    resolve = runs_for(:us, 3, 1, :resolve)
    materialize = runs_for(:us, 3, 1, :materialize)

    assert_equal(1, resolve.size)
    assert_equal(:quoted_empty_backfilled_kept_as_string, resolve.first.reason)
    assert_equal("", resolve.first.input)
    assert_equal("GENERAL", resolve.first.output) # String => pipeline continues

    assert_equal(1, materialize.size)
    # Converter 2 demonstrably received converter 1's output as its input.
    assert_equal("GENERAL", materialize.first.input)
    assert_equal(:GENERAL, materialize.first.output)
    assert_equal(:GENERAL, us_second.field(1))
  end

  def test_explicit_value_chains_and_eu_allows_explicit_default
    us_first, _us_second, _eu_first, _eu_second = interleave_rows

    # US explicit zone at position 3: passthrough then symbolize.
    us_resolve = runs_for(:us, 2, 3, :resolve).first
    us_materialize = runs_for(:us, 2, 3, :materialize).first
    assert_equal(:explicit_value_passed_through, us_resolve.reason)
    assert_equal("CA-9", us_resolve.output)
    assert_equal("CA-9", us_materialize.input)
    assert_equal(:"CA-9", us_materialize.output)
    assert_equal(:"CA-9", us_first.field(3))

    # EU explicit GENERAL at position 2 is accepted because the region allows it.
    eu_resolve = runs_for(:eu, 2, 2, :resolve).first
    eu_materialize = runs_for(:eu, 2, 2, :materialize).first
    assert_equal(:explicit_default_allowed, eu_resolve.reason)
    assert_equal("GENERAL", eu_resolve.output)
    assert_equal("GENERAL", eu_materialize.input)
    assert_equal(:GENERAL, eu_materialize.output)
  end

  def test_field_converter_selection_uses_position_and_region
    interleave_rows

    # US tax columns are positions 1 and 3; EU tax columns are 1 and 2.
    # Position 2 is a note in US but a tax column in EU.
    us_pos2 = runs_for(:us, 2, 2, :resolve).first
    eu_pos2 = runs_for(:eu, 2, 2, :resolve).first
    assert_equal(:not_a_tax_column, us_pos2.reason)
    assert_equal(:explicit_default_allowed, eu_pos2.reason)

    # Position 3 is a tax column in US but a note in EU.
    us_pos3 = runs_for(:us, 2, 3, :resolve).first
    eu_pos3 = runs_for(:eu, 2, 3, :resolve).first
    assert_equal(:explicit_value_passed_through, us_pos3.reason)
    assert_equal(:not_a_tax_column, eu_pos3.reason)
  end

  def test_same_named_cell_is_attributed_by_region_and_position_not_header
    us_first, _us_second, eu_first, _eu_second = interleave_rows

    # Both rows carry duplicate :tax_district headers. Header lookup alone only
    # ever sees the first one and cannot attribute the second.
    assert_equal([:ref_id, :tax_district, :note, :tax_district],
                 us_first.headers)
    assert_equal(:GENERAL, us_first[:tax_district]) # first column only

    # Two cells can share the same final value (both :GENERAL) yet must remain
    # distinguishable by (region, line, index) -- never by value equality.
    us_blank_key  = Run.new(region: :us, line: 2, index: 1).key
    eu_explicit_key = Run.new(region: :eu, line: 2, index: 2).key
    refute_equal(us_blank_key, eu_explicit_key)

    us_blank = runs_for(:us, 2, 1, :resolve).first
    eu_explicit = runs_for(:eu, 2, 2, :resolve).first
    assert_equal(:GENERAL, us_blank.output)
    assert_equal("GENERAL", eu_explicit.output)
    # Same eventual persisted value, opposite provenance.
    assert_equal(:blank_unquoted_backfilled_to_default, us_blank.reason)
    assert_equal(:explicit_default_allowed, eu_explicit.reason)

    # Positional access reaches the second same-named cell that the header
    # accessor cannot disambiguate.
    assert_equal(:"CA-9", us_first.field(3))
    assert_equal(:GENERAL, eu_first.field(2))
  end

  def test_interleaved_readers_keep_independent_state_and_lines
    us_first, us_second, eu_first, eu_second = interleave_rows

    assert_equal(3, @us_reader.lineno)
    assert_equal(3, @eu_reader.lineno)
    assert_equal(true, @us_reader.eof?)
    assert_equal(true, @eu_reader.eof?)

    # Multiline ordinary notes are intact and do not corrupt logical line count.
    assert_equal("warehouse A\nfloor 2", us_first.field(2))
    assert_equal("hub B\nline 9", eu_first.field(3))
    assert_equal("handover between regions:\nUS then EU", @handover_note)

    # The two readers' rows are not cross-contaminated.
    assert_equal("US-1", us_first.field(0))
    assert_equal("EU-1", eu_first.field(0))
    assert_equal("US-2", us_second.field(0))
    assert_equal("EU-2", eu_second.field(0))
  end

  # Build the explicit "original column -> persisted value" evidence table and
  # assert its contents end to end.
  def test_evidence_table_from_raw_column_to_persisted_value
    interleave_rows

    table = build_evidence_table

    # Spot-check one row of each lineage shape.
    blank = table.find { |row| row[:region] == :us && row[:line] == 2 && row[:index] == 1 }
    assert_equal(nil, blank[:raw])
    assert_equal(false, blank[:quoted])
    assert_equal([:resolve], blank[:stages_run])
    assert_equal(:GENERAL, blank[:final])

    quoted_empty = table.find { |row| row[:region] == :us && row[:line] == 3 && row[:index] == 1 }
    assert_equal("", quoted_empty[:raw])
    assert_equal(true, quoted_empty[:quoted])
    assert_equal([:resolve, :materialize], quoted_empty[:stages_run])
    assert_equal(:GENERAL, quoted_empty[:final])

    explicit = table.find { |row| row[:region] == :eu && row[:line] == 2 && row[:index] == 2 }
    assert_equal("GENERAL", explicit[:raw])
    assert_equal([:resolve, :materialize], explicit[:stages_run])
    assert_equal(:GENERAL, explicit[:final])

    # Every tax cell has exactly one persisted final value and an auditable
    # chain; blanks show a single stage, the rest show both.
    tax_cells = table.select { |row| REGION_CONFIGS[row[:region]][:tax_indices].include?(row[:index]) }
    assert_equal(8, tax_cells.size)
    tax_cells.each do |cell|
      refute_empty(cell[:stages_run])
      assert(cell[:final].is_a?(Symbol))
    end
  end

  # Replay both readers in the opposite interleave order and confirm the
  # recorded converter calls, positions, lines and final values are identical
  # regardless of read order.
  def test_replay_reverse_order_reproduces_lineage_and_values
    interleave_rows
    forward_trace = deep_dup_trace(@trace)

    @trace = []
    us = build_reader(:us, US_CSV)
    eu = build_reader(:eu, EU_CSV)

    # Reverse order: EU leads, US follows, row by row.
    eu_first = eu.shift
    us_first = us.shift
    us_second = us.shift
    eu_second = eu.shift

    # Final values on the row objects are unchanged by reading order.
    assert_equal(:GENERAL, us_first.field(1))
    assert_equal(:"CA-9", us_first.field(3))
    assert_equal(:GENERAL, eu_first.field(2))
    assert_equal(:GENERAL, us_second.field(1))
    assert_equal(:"DE-3", eu_second.field(2))

    # Compare per-cell evidence, independent of the global interleaving order.
    forward_by_key = forward_trace.group_by(&:key)
    reverse_by_key = @trace.group_by(&:key)
    assert_equal(forward_by_key.keys.sort, reverse_by_key.keys.sort)

    forward_by_key.each do |key, forward_runs|
      reverse_runs = reverse_by_key.fetch(key)
      assert_equal(forward_runs.map(&:stage), reverse_runs.map(&:stage))
      assert_equal(forward_runs.map(&:reason), reverse_runs.map(&:reason))
      assert_equal(forward_runs.map(&:input), reverse_runs.map(&:input))
      assert_equal(forward_runs.map(&:output), reverse_runs.map(&:output))
    end
  end

  # Render the audit evidence as a human-readable table: each row maps one
  # original source column (region / logical line / physical index / original
  # header / raw quoted cell) through the converters that actually ran to the
  # persisted value. This is what an inbound reviewer reads.
  def test_rendered_evidence_table_maps_raw_column_to_persisted_value
    interleave_rows

    rendered = render_evidence_table
    lines = rendered.lines

    assert_equal(
      "region line index source_header   raw(quoted)                    stages                final",
      lines.first.chomp)
    # One data line per physical cell: 2 regions x 2 rows x 4 columns = 16.
    assert_equal(16, lines.size - 1)

    # Blank (unquoted): single stage, raw shown as nil, final :GENERAL.
    blank_line = table_line(lines, :us, 2, 1)
    assert_equal(
      "us     2    1     Tax District    nil                            [resolve]             :GENERAL",
      blank_line)

    # Quoted empty text: both stages, raw shown as "" with quoted flag.
    quoted_line = table_line(lines, :us, 3, 1)
    assert_equal(
      "us     3    1     Tax District    \"\"(quoted)                     [resolve,materialize] :GENERAL",
      quoted_line)

    # EU explicit default, second same-named column at position 2.
    explicit_line = table_line(lines, :eu, 2, 2)
    assert_equal(
      "eu     2    2     Sender Zone     \"GENERAL\"                      [resolve,materialize] :GENERAL",
      explicit_line)
  end

  private

  def table_line(lines, region, line, index)
    found = lines.find do |text|
      cells = text.split
      cells[0] == region.to_s &&
        cells[1] == line.to_s &&
        cells[2] == index.to_s
    end
    assert_not_nil(found, "no evidence row for #{[region, line, index]}")
    found&.chomp
  end

  def render_evidence_table
    columns = ["region", "line", "index", "source_header", "raw(quoted)",
               "stages", "final"]
    rows = build_evidence_table.map do |cell|
      raw = cell[:raw].inspect
      raw = "#{raw}(quoted)" if cell[:quoted]
      final = ":#{cell[:final]}".gsub("\n", '\n')
      [
        cell[:region].to_s,
        cell[:line].to_s,
        cell[:index].to_s,
        cell[:source_header],
        raw,
        "[#{cell[:stages_run].join(",")}]",
        final,
      ]
    end
    widths = columns.map.with_index do |column, i|
      ([column] + rows.map { |row| row[i] }).map(&:length).max
    end
    table = [columns.map.with_index { |column, i| column.ljust(widths[i]) }
             .join(" ").rstrip]
    rows.each do |row|
      table << row.map.with_index { |value, i| value.ljust(widths[i]) }
                  .join(" ").rstrip
    end
    table.join("\n") + "\n"
  end

  def source_header(region, index)
    header_runs_for(region).find { |run| run.index == index }.input
  end

  def build_evidence_table
    # Group field-converter runs by physical cell and join with the raw value
    # from unconverted_fields is already captured as each run's input/output.
    cell_keys = @trace.map(&:key).uniq
    cell_keys.filter_map do |key|
      region, line, index = key
      field_runs = runs_for(region, line, index).reject { |run| run.stage == :header }
      next if field_runs.empty?

      first = field_runs.first
      {
        region: region,
        line: line,
        index: index,
        source_header: source_header(region, index),
        header: first.header,
        raw: first.input,
        quoted: first.quoted,
        stages_run: field_runs.map(&:stage),
        reasons: field_runs.map(&:reason),
        final: field_runs.last.output,
      }
    end
  end

  def deep_dup_trace(trace)
    trace.map { |run| Run.new(run.to_h) }
  end
end
