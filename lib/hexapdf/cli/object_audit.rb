# -*- encoding: utf-8; frozen_string_literal: true -*-

require 'json'
require 'hexapdf/cli/command'
require 'hexapdf/object_audit'

module HexaPDF
  module CLI

    # Audits the complete indirect-object inventory of a PDF, including objects
    # stored in object streams.
    #
    # For every object number the command reports whether the entry is readable
    # in its own range. A truncated object-stream tail is diagnosed for the
    # affected entry only (object stream number, stream index, claimed object
    # number and byte range); healthy siblings in the same stream remain listed
    # as readable. The inventory is deterministic and independent of the order
    # in which objects were accessed.
    class ObjectAudit < Command

      def initialize #:nodoc:
        super('object-audit', takes_commands: false)
        short_desc("Audit the complete object inventory of a PDF")
        long_desc(<<~EOF)
          Audits all indirect objects of the current revision, including objects
          inside object streams. Each object-stream entry is parsed within its own
          byte range, so a truncated tail only produces a localized diagnostic for
          the affected object number and range while all independently readable
          sibling objects are still reported.

          Use --format json for machine-readable output. The command exits with
          status 1 if a damaged or inconsistent entry is found.
        EOF

        @format = 'text'
        options.on('--format FORMAT', [:text, :json],
                   "Output format (text or json; default: text)") do |format|
          @format = format.to_s
        end
        options.on("--password PASSWORD", "-p", String,
                   "The password for decryption. Use - for reading from standard input.") do |pwd|
          @password = (pwd == '-' ? read_password : pwd)
        end
        @password = nil
      end

      def execute(file) #:nodoc:
        with_document(file, password: @password) do |document|
          report = HexaPDF::ObjectAuditor.audit_document(document)
          if @format == 'json'
            puts JSON.pretty_generate(report.to_h)
          else
            print_text_report(report)
          end
          exit(1) unless report.complete?
        end
      end

      private

      def print_text_report(report)
        puts "Object inventory: #{report.entries.size} object(s) - " \
             "#{report.readable_entries.size} readable, #{report.damaged_entries.size} damaged, " \
             "#{report.free_entries.size} free"
        puts "Inventory signature: #{report.inventory_digest}"
        report.entries.each do |entry|
          location =
            case entry.kind
            when :compressed
              "ObjStm #{entry.objstm_oid},0 index #{entry.index}" +
                (entry.offset ? " range=[#{entry.offset},#{entry.end_offset})" : '')
            when :direct then 'direct object'
            when :free then 'free entry'
            end
          identity = entry.header_oid && entry.header_oid != entry.oid ?
                     " xref=#{entry.oid} header=#{entry.header_oid} MISMATCH" :
                     " oid=#{entry.oid},#{entry.gen}"
          case entry.status
          when :readable
            puts "  OK   #{identity} #{location} #{entry.summary} #{entry.digest[0, 12]}"
          when :free
            puts "  FREE oid=#{entry.oid},#{entry.gen}"
          else
            puts "  BAD  #{identity} #{location} #{entry.summary}"
            if entry.error_message
              pos = entry.error_pos ? " (stream byte #{entry.error_pos})" : ''
              puts "       #{entry.error_class}: #{entry.error_message}#{pos}"
            end
          end
        end
      end

    end

  end
end
