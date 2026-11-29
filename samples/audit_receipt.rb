#!/usr/bin/env ruby
# frozen_string_literal: true

$LOAD_PATH << '../lib'

require 'zip'
require 'fileutils'
require 'json'

# Demonstrates the audit receipt for archive changes.
#
# A receipt is a content-free record of what changed during one open of an
# archive (added / renamed / removed members) plus a version that identifies
# the archive as actually written. It is produced only after a write that
# succeeds and can be reopened, so a failed write never yields a fresh
# receipt.
#
# This sample:
#   1. builds a small archive;
#   2. performs a first round of changes that commits successfully and prints
#      the receipt;
#   3. performs a second round that fails mid-write and shows that the archive
#      on disk and the receipt are both unchanged;
#   4. has an independent reader reopen the archive, recompute its version and
#      compare it to the receipt.

TMP = ::File.join(Dir.mktmpdir('rubyzip-audit-sample'))
ARCHIVE = ::File.join(TMP, 'records.zip')
SRC = ::File.join(TMP, 'attachment.txt')
PUBLIC_NAMES = %w[manifest.txt legacy.txt renamed.txt obsolete.txt summary.txt].freeze

def build_archive
  ::Zip::File.open(ARCHIVE, create: true) do |zf|
    zf.get_output_stream('manifest.txt') { |os| os.write 'public manifest' }
    zf.get_output_stream('legacy.txt')   { |os| os.write 'to be renamed' }
    zf.get_output_stream('obsolete.txt') { |os| os.write 'to be removed' }
  end
end

def show(title, receipt)
  puts title
  if receipt.nil?
    puts '  (no receipt yet)'
  else
    puts "  version:  #{receipt.version}"
    puts "  summary:  #{receipt.summary}"
    puts "  changes:  #{receipt.changes.map(&:to_h)}"
  end
  puts
end

begin
  build_archive
  puts "Archive: #{ARCHIVE}"
  puts

  zf = ::Zip::File.new(ARCHIVE, audit: true, audit_public_names: PUBLIC_NAMES)

  # --- Round one: changes that will be written successfully. ---
  zf.get_output_stream('summary.txt') { |os| os.write 'new summary' }
  zf.rename('legacy.txt', 'renamed.txt')
  zf.remove('obsolete.txt')
  zf.commit
  round_one = zf.audit_receipt
  show('Round 1 (successful write):', round_one)

  bytes_after_round_one = ::File.binread(ARCHIVE)

  # --- Round two: a change whose source disappears before the write. ---
  ::File.write(SRC, 'temporary attachment body')
  zf.add('attachment.txt', SRC)
  ::File.delete(SRC) # the write will fail when it tries to read this
  begin
    zf.commit
    puts 'ERROR: expected the second write to fail'
  rescue StandardError => e
    puts "Round 2 (failed write): #{e.class}"
    show('Receipt after the failed write:', zf.audit_receipt)
  end

  puts "Archive bytes unchanged by the failed write: " \
       "#{::File.binread(ARCHIVE) == bytes_after_round_one}"
  puts

  # --- Independent reader: verify the receipt against what is really on disk. ---
  actual_names = ::Zip::File.open(ARCHIVE) { |reader| reader.entries.map(&:name).sort }
  recomputed_version = ::Zip::AuditJournal.version_for(ARCHIVE)

  puts 'Independent reader:'
  puts "  members on disk:     #{actual_names}"
  puts "  recomputed version:  #{recomputed_version}"
  puts "  receipt version:     #{round_one.version}"
  puts "  version matches:     #{recomputed_version == round_one.version}"

  # The receipt's disclosed names must line up with the committed directory:
  # every added/renamed destination is present, every removal is gone.
  destinations = round_one.changes.map(&:to).compact.sort
  removals     = round_one.changes.select { |c| c.kind == :removed }
  names_match =
    (destinations - actual_names).empty? &&
    removals.none? { |c| actual_names.include?(c.from) }
  puts "  disclosed names reconcile with disk: #{names_match}"

  puts
  puts 'Receipt as JSON (safe to hand to an auditor):'
  puts JSON.pretty_generate(round_one.to_h)
ensure
  begin
    zf&.close
  rescue StandardError
    nil
  end
  ::FileUtils.rm_rf(TMP)
end
