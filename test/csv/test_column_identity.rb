# -*- coding: utf-8 -*-
# frozen_string_literal: false

require "fileutils"
require "tmpdir"

require_relative "helper"

class TestCSVColumnIdentity < Test::Unit::TestCase
  extend DifferentOFS

  NORMALIZE = lambda do |header|
    header.to_s.strip.downcase.gsub(/[\s_\-]+/, "")
  end

  FIXTURE = <<~CSV.freeze
    ApprovedAmount,Approved Amount
    100,1000
    200,2000
  CSV

  def parse_fixture(**options)
    CSV.parse(FIXTURE, headers: true,
                        header_converters: [NORMALIZE],
                        converters: [->(field) { field.to_i }],
                        **options)
  end

  def test_column_identity_coordinates_and_equality
    first = CSV::ColumnIdentity.new("ApprovedAmount", 0)
    second = CSV::ColumnIdentity.new("Approved Amount", 1)

    assert_equal("ApprovedAmount", first.name)
    assert_equal(0, first.index)
    assert_equal("ApprovedAmount", first.original_header)
    assert_equal("ApprovedAmount", first.original_name)
    assert_equal(0, first.position)

    assert_equal(first, CSV::ColumnIdentity.new("ApprovedAmount", 0))
    assert_not_equal(first, second)
    assert_equal(first.hash, CSV::ColumnIdentity.new("ApprovedAmount", 0).hash)
    assert_equal("0:\"ApprovedAmount\"", first.key)
    assert_include(first.inspect, "index=0")
    assert_include(first.inspect, "ApprovedAmount")
    assert_predicate(first, :frozen?)
  end

  def test_column_header_is_a_string_that_carries_identity
    identity = CSV::ColumnIdentity.new("Approved Amount", 1)
    header = CSV::ColumnHeader.new("approvedamount", identity)

    assert_kind_of(String, header)
    assert_equal("approvedamount", header)
    assert_equal("approvedamount", header.to_s)
    assert_equal(identity, header.column_identity)
    assert_predicate(header, :frozen?)
    assert_equal(true, header == "approvedamount")
    assert_equal(true, "approvedamount" == header)

    wrapped = CSV::ColumnHeader.wrap("Approved Amount", identity)
    assert_instance_of(CSV::ColumnHeader, wrapped)
    assert_equal(identity, wrapped.column_identity)
    assert_same(header, CSV::ColumnHeader.wrap(header, identity))
    assert_nil(CSV::ColumnHeader.wrap(nil, identity))
    assert_equal(:symbol_header, CSV::ColumnHeader.wrap(:symbol_header, identity))
  end

  def test_parsed_rows_carry_original_identities_after_header_normalization
    table = parse_fixture
    row = table.first

    assert_equal(["approvedamount", "approvedamount"], row.headers)
    assert(row.headers.all? { |header| header.is_a?(CSV::ColumnHeader) })

    identities = row.column_identities
    assert_equal(2, identities.size)
    assert_equal([0, 1], identities.map(&:index))
    assert_equal(["ApprovedAmount", "Approved Amount"],
                 identities.map(&:name))
    assert_equal(["ApprovedAmount", "Approved Amount"], row.original_headers)
    assert_equal([100, 1000], row.fields)
  end

  def test_identity_is_captured_without_converters_too
    row = CSV.parse("Name,Value\na,1\n", headers: true).first

    assert_equal(["Name", "Value"], row.original_headers)
    assert_equal([0, 1], row.column_identities.map(&:index))
    assert(row.headers.all? { |header| header.is_a?(CSV::ColumnHeader) })
  end

  def test_supplied_array_and_string_headers_keep_identities
    row = CSV.parse("100,1000\n",
                    headers: ["ApprovedAmount", "Approved Amount"],
                    header_converters: [NORMALIZE]).first

    assert_equal(["approvedamount", "approvedamount"], row.headers)
    assert_equal(["ApprovedAmount", "Approved Amount"], row.original_headers)
    assert_equal([0, 1], row.column_identities.map(&:index))

    row_string = CSV.parse("100,1000\n",
                           headers: "ApprovedAmount,Approved Amount",
                           header_converters: [NORMALIZE]).first
    assert_equal(["ApprovedAmount", "Approved Amount"],
                 row_string.original_headers)
  end

  def test_return_headers_row_carries_identities
    yielded = []
    CSV.parse(FIXTURE, headers: true,
                       header_converters: [NORMALIZE],
                       return_headers: true) do |row|
      yielded << row
    end

    header_row = yielded.first
    assert_predicate(header_row, :header_row?)
    assert_equal(["approvedamount", "approvedamount"], header_row.headers)
    assert_equal(["ApprovedAmount", "Approved Amount"],
                 header_row.column_identities.map(&:name))
  end

  def test_legacy_first_match_lookup_is_unchanged
    table = parse_fixture
    row = table.first

    # The normalized display name is duplicated; name access keeps the
    # historical first-match semantics (the legacy column, index 0).
    assert_equal(100, row["approvedamount"])
    assert_equal(200, table[1]["approvedamount"])
    assert_equal(100, row.fetch("approvedamount"))
    assert_equal(0, row.index("approvedamount"))
    assert_equal({"approvedamount" => 100}, row.to_h)
  end

  def test_identity_bound_lookup_selects_the_approved_column
    table = parse_fixture
    row = table.first
    approved = row.column_identities[1]

    assert_equal("Approved Amount", approved.name)
    assert_equal(1, approved.index)
    assert_equal(1000, row[approved])
    assert_equal(2000, table[1][approved])

    assert_equal(approved, row.column_identity(approved))
    assert_equal(1, row.column_identity(1).index)
    assert_equal("ApprovedAmount", row.column_identity(0).name)
    assert_equal(0, row.column_identity("approvedamount").index) # first match
    assert_equal(1, row.column_identity("approvedamount", 1).index)
    assert_equal([0, 1], row.column_identity(0..1).map(&:index))
    assert_nil(row.column_identity(9))
  end

  def test_select_columns_by_integer_reorders_and_preserves_identity
    row = parse_fixture.first

    reordered = row.select_columns(1, 0)
    assert_instance_of(CSV::Row, reordered)
    assert_equal(["approvedamount", "approvedamount"], reordered.headers)
    assert_equal([1000, 100], reordered.fields)
    assert_equal([1, 0], reordered.column_identities.map(&:index))
    assert_equal(["Approved Amount", "ApprovedAmount"],
                 reordered.original_headers)

    # The original row is untouched.
    assert_equal([100, 1000], row.fields)
    assert_equal([0, 1], row.column_identities.map(&:index))
  end

  def test_select_columns_by_identity_survives_reorder_and_slice
    row = parse_fixture.first
    approved = row.column_identities[1]

    reordered = row.select_columns(1, 0)
    sliced = reordered.select_columns(0)
    projected = reordered.select_columns(approved)

    assert_equal([1000], sliced.fields)
    assert_equal(1, sliced.column_identities[0].index)
    assert_equal("Approved Amount", sliced.column_identities[0].name)

    assert_equal([1000], projected.fields)
    assert_equal(1, projected.column_identities[0].index)
    assert_equal(approved, projected.column_identities[0])
    assert_same(row.headers[1], projected.headers[0])
    assert_equal(approved, projected.headers[0].column_identity)
  end

  def test_select_columns_supports_ranges_offsets_repeats_and_headers
    row = parse_fixture.first

    assert_equal([100, 1000], row.select_columns(0..1).fields)
    assert_equal([1000], row.select_columns(1..1).fields)
    assert_equal([1000], row.select_columns(["approvedamount", 1]).fields)
    assert_equal([1000, 1000], row.select_columns(1, 1).fields)

    by_header = row.select_columns("approvedamount")
    assert_equal([100], by_header.fields)
    assert_equal(0, by_header.column_identities.first.index)

    by_header_offset = row.select_columns(["approvedamount", 1])
    assert_equal(1, by_header_offset.column_identities.first.index)
  end

  def test_row_constructor_identities_keyword_wraps_plain_headers
    identity = CSV::ColumnIdentity.new("Proper Name", 0)
    row = CSV::Row.new(["display"], ["value"], identities: [identity])

    assert_instance_of(CSV::ColumnHeader, row.headers[0])
    assert_equal(identity, row.column_identity(0))
    assert_equal(["display"], row.headers)
    assert_equal(["value"], row.fields)

    plain = CSV::Row.new(["a", "b"], [1, 2])
    assert_equal([nil, nil], plain.column_identities)
    assert_equal([nil, nil], plain.original_headers)
    assert_equal([1], plain.select_columns(0).fields)
  end

  def test_table_select_columns_projects_identity_for_every_row
    table = parse_fixture
    approved = table.column_identities.fetch(1)

    export = table.select_columns(approved)
    assert_instance_of(CSV::Table, export)
    assert_equal(2, export.size)
    assert_equal(["approvedamount"], export.headers)
    assert_equal([1000, 2000], export.map { |row| row.fields.first })
    assert(export.each.all? { |row| row.column_identities[0].index == 1 })
    assert_equal("approvedamount\n1000\n2000\n", export.to_csv)

    assert_equal([0, 1], table.column_identities.map(&:index))
  end

  def test_public_export_file_rereads_to_approved_values_without_identity_leak
    table = parse_fixture
    approved = table.column_identities[1]
    export = table.select_columns(approved)

    Dir.mktmpdir do |dir|
      path = File.join(dir, "public_export.csv")
      CSV.open(path, "w", headers: export.headers, write_headers: true) do |csv|
        export.each { |row| csv << row }
      end

      bytes = File.binread(path)
      assert_equal("approvedamount\n1000\n2000\n", bytes)
      assert_not_include(bytes, "Approved Amount")
      assert_not_include(bytes, "ApprovedAmount")

      reread = CSV.read(path, headers: true)
      assert_equal(["approvedamount"], reread.headers)
      assert_equal(["1000", "2000"],
                   reread.map { |row| row["approvedamount"] })

      # The original internal table and row remain usable after export.
      assert_equal([100, 1000], table.first.fields)
      assert_equal(100, table.first["approvedamount"])
      assert_equal(1000, table.first[approved])
    end
  end

  def test_identity_store_works_for_non_string_converted_headers
    source = "ApprovedAmount,ApprovedAmount\n100,1000\n"
    table = CSV.parse(source, headers: true,
                              header_converters: [->(_header) { :normalized }])
    row = table.first

    assert_equal([:normalized, :normalized], row.headers)
    assert_equal(["ApprovedAmount", "ApprovedAmount"], row.original_headers)
    assert_equal([0, 1], row.column_identities.map(&:index))
    assert_equal("1000", row[row.column_identities[1]])

    projected = row.select_columns(row.column_identities[1])
    assert_equal([:normalized], projected.headers)
    assert_equal([1], projected.column_identities.map(&:index))
    assert_equal(["1000"], projected.fields)
  end

  def test_identities_survive_dup_and_stay_aligned_with_mutations
    row = parse_fixture.first
    duplicate = row.dup

    assert_equal(row.column_identities, duplicate.column_identities)
    assert_not_same(row.column_identities, duplicate.column_identities)

    row << ["Extra", 9]
    assert_equal(row.size, row.column_identities.size)
    assert_nil(row.column_identities.last)
    assert_equal([0, 1, nil], row.column_identities.map { |identity| identity&.index })

    removed = row.delete(0)
    assert_equal(["approvedamount", 100], removed)
    assert_equal(row.size, row.column_identities.size)
    assert_equal([1, nil], row.column_identities.map { |identity| identity&.index })
    assert_equal([1000, 9], row.fields)

    row.delete_if { |header, _value| header == "approvedamount" }
    assert_equal(row.size, row.column_identities.size)
    assert_equal([nil], row.column_identities.map { |identity| identity&.index })
    assert_equal([9], row.fields)
  end

  def test_acceptance_script_passes_and_writes_artifacts
    script = File.expand_path("../../scripts/acceptance_column_identity.rb", __dir__)
    assert(File.exist?(script), "acceptance script missing: #{script}")

    Dir.mktmpdir do |out_dir|
      success = system(
        { "ACCEPTANCE_OUT_DIR" => out_dir },
        RbConfig.ruby, script
      )
      assert(success, "acceptance script exited non-zero")
      assert(File.exist?(File.join(out_dir, "public_export_57204.csv")))
      assert(File.exist?(File.join(out_dir, "column_identity_receipt.json")))
    end
  end
end
