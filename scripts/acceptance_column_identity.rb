#!/usr/bin/env ruby
# frozen_string_literal: true

# Acceptance scenario for task FB-20261204-WORK-57204
# 「同名转换表头的可公开列身份」(public column identity for normalized,
# colliding CSV headers).
#
# The financial service canonicalizes CSV headers.  Two distinct original
# audit columns normalize to the same public display name and carry
# different values in a two-row fixture.  The pipeline below:
#   1. parses the fixture through header normalization and field conversion;
#   2. keeps the internal original Row object, whose name lookup still
#      returns the FIRST matching column (legacy behavior);
#   3. binds the audit-approved column by its original column identity
#      (original header + original source position);
#   4. reorders and slices columns, then projects and writes only the
#      approved column to a public CSV artifact;
#   5. re-reads the finished file from disk and checks the values, the
#      carried column identity, and the preserved original row.
#
# Run with the project's locked Ruby 3.3 environment:
#   sh .feedback/ruby-env.sh ruby scripts/acceptance_column_identity.rb
# or directly against the working tree:
#   ruby -Ilib scripts/acceptance_column_identity.rb
#
# The script exits 0 when every check passes and 1 otherwise.  Artifacts
# (the public export and an identity receipt) are written under
# tmp/acceptance-57204 unless ACCEPTANCE_OUT_DIR is set.

require "fileutils"
require "json"

require_relative "../lib/csv"

module ColumnIdentityAcceptance
  TASK_ID = "FB-20261204-WORK-57204"
  PUBLIC_HEADER = "approvedamount"

  # Two distinct audit headers that the service's header normalization
  # collapses to the same display name.  Column 0 is the legacy alias
  # ("ApprovedAmount"); column 1 is the audit-approved proper field
  # ("Approved Amount") at original source index 1.
  FIXTURE_CSV = <<~CSV
    ApprovedAmount,Approved Amount
    100,1000
    200,2000
  CSV

  # Financial header canonicalization: trim, lowercase and drop spaces,
  # underscores and hyphens.  Both source headers become
  # "approvedamount".
  NORMALIZE_HEADER = lambda do |header|
    header.to_s.strip.downcase.gsub(/[\s_\-]+/, "")
  end

  # The fixture values pass through conversion before selection/export.
  CONVERT_FIELD = lambda { |field| field.to_i }

  def self.run(out_dir)
    FileUtils.mkdir_p(out_dir)
    checks = []
    check = ->(condition, message) do
      checks << [condition, message]
      puts "#{condition ? "  PASS" : "  FAIL"}  #{message}"
    end

    puts "== #{TASK_ID}: same normalized header, distinct original columns =="
    puts "Fixture:"
    FIXTURE_CSV.each_line { |line| puts "    | #{line.chomp}" }

    table = CSV.parse(
      FIXTURE_CSV,
      headers: true,
      header_converters: [NORMALIZE_HEADER],
      converters: [CONVERT_FIELD]
    )

    original_row = table.first
    second_row = table[1]
    original_rows = table.each.to_a

    # ------------------------------------------------------------------
    # Result 3 (kept internal object): the original row keeps working.
    # ------------------------------------------------------------------
    puts "\n== A. Internal original row object (legacy first-match lookup) =="

    check.call(original_row.is_a?(CSV::Row),
               "parsed first record is a CSV::Row")
    check.call(table.first.equal?(original_row),
               "the retained original row is the exact object from the table")
    check.call(original_rows.size == 2 && original_rows.all? { |r| r.is_a?(CSV::Row) },
               "the two-row fixture yields two original CSV::Row objects")

    check.call(original_row.headers == [PUBLIC_HEADER, PUBLIC_HEADER],
               "normalization gives two identical display headers " \
               "(#{original_row.headers.inspect})")
    check.call(original_row.headers.all? { |h| h.is_a?(CSV::ColumnHeader) },
               "display headers carry identity-bearing CSV::ColumnHeader objects")

    # Existing callers using row[name] get the FIRST match, exactly as
    # before this change; that first column is the unapproved legacy one.
    check.call(original_row[PUBLIC_HEADER] == 100,
               "legacy row['#{PUBLIC_HEADER}'] returns the FIRST match " \
               "value 100 (got #{original_row[PUBLIC_HEADER].inspect})")
    check.call(second_row[PUBLIC_HEADER] == 200,
               "legacy first-match on row 2 returns 200 " \
               "(got #{second_row[PUBLIC_HEADER].inspect})")
    check.call(original_row.fetch(PUBLIC_HEADER) == 100,
               "legacy row.fetch(name) still returns the first match")
    check.call(original_row.index(PUBLIC_HEADER) == 0,
               "legacy row.index(name) still reports the first position 0")

    check.call(original_row.fields == [100, 1000],
               "the original row still holds both converted columns " \
               "(#{original_row.fields.inspect})")
    check.call(original_row.original_headers == ["ApprovedAmount", "Approved Amount"],
               "original_headers preserves both pre-conversion names " \
               "(#{original_row.original_headers.inspect})")

    frozen_fields = original_row.fields.dup
    frozen_identities = original_row.column_identities.map(&:itself)

    # ------------------------------------------------------------------
    # Result 2: column identity binds the approved original column.
    # ------------------------------------------------------------------
    puts "\n== B. Column identity maps back to the approved original column =="

    identities = original_row.column_identities
    check.call(identities.size == 2,
               "each of the two columns has a column identity")
    check.call(identities[0].is_a?(CSV::ColumnIdentity) &&
               identities[0].index == 0 &&
               identities[0].name == "ApprovedAmount",
               "identity[0] is original index 0 / 'ApprovedAmount' " \
               "(#{identities[0].inspect})")
    check.call(identities[1].index == 1 &&
               identities[1].name == "Approved Amount",
               "identity[1] is original index 1 / 'Approved Amount' " \
               "(#{identities[1].inspect})")
    check.call(identities[0] != identities[1] &&
               identities[0] == CSV::ColumnIdentity.new("ApprovedAmount", 0),
               "the two identities are distinct and compare by original coordinates")

    approved = identities.find { |identity| identity.name == "Approved Amount" }
    check.call(!approved.nil? && approved.index == 1,
               "audit approval resolves to the proper original column " \
               "'Approved Amount' at source index 1")

    check.call(original_row[approved] == 1000,
               "identity-bound row[approved_identity] returns the approved " \
               "value 1000 (got #{original_row[approved].inspect}), not the first match 100")
    check.call(second_row[approved] == 2000,
               "identity-bound lookup on row 2 returns approved value 200 " \
               "got #{second_row[approved].inspect}")
    check.call(original_row.column_identity(approved)&.index == 1,
               "column_identity(approved) resolves back to original index 1")

    # Reorder the two columns (approved first), then slice the first
    # position of the reordered row, then project by identity.
    reordered = original_row.select_columns(1, 0)
    check.call(reordered.fields == [1000, 100],
               "select_columns(1, 0) reorders values to [1000, 100] " \
               "(got #{reordered.fields.inspect})")
    check.call(reordered.column_identities.map(&:index) == [1, 0],
               "after reorder the identity coordinates travel in the new " \
               "order [1, 0] (got #{reordered.column_identities.map(&:index).inspect})")

    sliced = reordered.select_columns(0)
    check.call(sliced.fields == [1000] &&
               sliced.column_identities[0].index == 1 &&
               sliced.column_identities[0].name == "Approved Amount",
               "slicing position 0 of the reordered row still maps to " \
               "original column index 1 / 'Approved Amount'")

    export_row = reordered.select_columns(approved)
    check.call(export_row.size == 1 && export_row.fields == [1000],
               "identity projection selects exactly the approved column " \
               "value 1000 (got #{export_row.fields.inspect})")
    check.call(export_row.column_identities[0] == approved &&
               export_row.column_identities[0].index == 1,
               "the projected export column carries the approved identity " \
               "and still points at original index 1 despite being at " \
               "output position 0")

    export_row_2 = second_row.select_columns(approved)
    check.call(export_row_2.fields == [2000] &&
               export_row_2.column_identities[0].index == 1,
               "the second row's projection yields approved value 2000 " \
               "with the same original identity")

    # Identity must also survive an ordinary header slice + Row rebuild,
    # because the binding rides on the identity-bearing header string.
    rebuilt = CSV::Row.new(
      original_row.headers.values_at(1),
      original_row.fields.values_at(1)
    )
    check.call(rebuilt.fields == [1000] &&
               rebuilt.column_identity(0)&.name == "Approved Amount" &&
               rebuilt.column_identity(0)&.index == 1,
               "rebuilding a Row from sliced identity headers keeps the " \
               "original column binding")

    export_table = table.select_columns(approved)
    check.call(export_table.size == 2 &&
               export_table.headers == [PUBLIC_HEADER] &&
               export_table.each.all? { |row| row.column_identities[0]&.index == 1 },
               "table-level select_columns yields a two-row one-column " \
               "export table bound to original index 1")

    # The original internal row must be untouched by all projections.
    check.call(original_row.fields == frozen_fields &&
               original_row.column_identities == frozen_identities &&
               original_row.size == 2,
               "the internal original row object is not mutated by " \
               "reordering, slicing or export projection")

    # ------------------------------------------------------------------
    # Result 1: values re-read from the finished public artifact.
    # ------------------------------------------------------------------
    puts "\n== C. Finished public export re-read from disk =="

    export_path = File.join(out_dir, "public_export_57204.csv")
    CSV.open(export_path, "w", headers: export_table.headers,
                                write_headers: true) do |csv|
      export_table.each { |row| csv << row }
    end

    artifact_bytes = File.binread(export_path)
    expected_bytes = "#{PUBLIC_HEADER}\n1000\n2000\n"
    check.call(artifact_bytes == expected_bytes,
               "artifact bytes are exactly the public header plus the " \
               "approved converted values " \
               "(#{artifact_bytes.inspect} vs #{expected_bytes.inspect})")

    # A fresh reader sees only the public CSV; no in-memory identity is
    # involved in this re-read.
    reread = CSV.read(export_path, headers: true)
    reread_values = reread.map { |row| row[PUBLIC_HEADER] }
    check.call(reread.headers == [PUBLIC_HEADER],
               "re-read headers are the single normalized public name " \
               "(#{reread.headers.inspect})")
    check.call(reread_values == ["1000", "2000"],
               "re-read values equal the approved column's converted values " \
               "(#{reread_values.inspect})")
    check.call(reread_values == [1000, 2000].map(&:to_s) &&
               reread_values != ["100", "200"],
               "re-read values are the approved source (1000/2000), not " \
               "the first-match legacy column (100/200)")
    check.call(!artifact_bytes.include?("Approved Amount") &&
               !artifact_bytes.include?("ApprovedAmount"),
               "the public file contains no original audit header names " \
               "(identity stays internal)")

    # The same artifact must also be consumable by a caller that only knows
    # the normalized display name via the ordinary row-object API.
    consumer_row = CSV.read(export_path, headers: true).first
    check.call(consumer_row[PUBLIC_HEADER] == "1000",
               "ordinary name-based consumption of the finished file " \
               "returns the exported approved value")

    # ------------------------------------------------------------------
    # Identity receipt for the review record.
    # ------------------------------------------------------------------
    receipt = {
      task_id: TASK_ID,
      fixture_csv: FIXTURE_CSV.strip,
      header_normalization: "strip + downcase + remove [_\\s-]",
      public_display_header: PUBLIC_HEADER,
      source_columns: original_row.column_identities.map.with_index do |identity, index|
        {
          original_index: identity.index,
          original_header: identity.name,
          display_header: original_row.headers[index].to_s,
          converted_values_by_row: original_rows.map { |row| row[index] }
        }
      end,
      audit_approved: {
        original_index: approved.index,
        original_header: approved.name
      },
      legacy_first_match_display_name: PUBLIC_HEADER,
      legacy_first_match_values: original_rows.map { |row| row[PUBLIC_HEADER] },
      export_artifact: export_path,
      export_artifact_bytes: artifact_bytes,
      reread_headers: reread.headers,
      reread_values_by_row: reread.map { |row| row.to_h },
      internal_original_row: {
        object_id: original_row.object_id,
        headers: original_row.headers.map(&:to_s),
        original_headers: original_row.original_headers,
        fields: original_row.fields
      }
    }
    receipt_path = File.join(out_dir, "column_identity_receipt.json")
    File.write(receipt_path, JSON.pretty_generate(receipt))
    puts "\n  receipt: #{receipt_path}"
    puts "  artifact: #{export_path}"

    failed = checks.count { |ok, _| !ok }
    puts "\n#{checks.size - failed}/#{checks.size} checks passed"
    if failed.zero?
      puts "ALL ACCEPTANCE CHECKS PASSED"
      0
    else
      puts "ACCEPTANCE FAILED: #{failed} check(s)"
      1
    end
  rescue => error
    puts "\nACCEPTANCE FAILED: #{error.class}: #{error.message}"
    puts error.backtrace.first(15).map { |line| "  #{line}" }
    1
  end
end

if __FILE__ == $PROGRAM_NAME
  out_dir = ENV["ACCEPTANCE_OUT_DIR"] ||
            File.expand_path("../tmp/acceptance-57204", __dir__)
  exit(ColumnIdentityAcceptance.run(out_dir))
end
