# frozen_string_literal: true
require_relative 'helper'

module Psych
  class TestDocumentImporter < TestCase
    # Reads the stream in small pieces, so the parser sees document boundaries
    # arrive in separate reads.
    class ChunkedReader
      def initialize content, chunk: 7
        @content = content
        @chunk = chunk
        @io = StringIO.new(content)
      end

      def external_encoding
        Encoding::UTF_8
      end

      def read length
        @io.read([length, @chunk].min)
      end
    end

    THREE_DOCUMENTS = <<~YAML
      ---
      name: first
      ---
      name: second
      ---
      name: third
    YAML

    def setup
      super
      @submitted = []
      @markers = []
    end

    def importer policy: nil, submitter: nil
      Psych::DocumentImporter.new(
        policy: policy,
        submitter: submitter || ->(document, number) {
          @submitted << [number, document.to_ruby]
        }
      )
    end

    def three_document_submitter fail_at: 3
      ->(document, number) {
        @submitted << [number, document.to_ruby]
        if number == fail_at
          @markers << :written
          raise "submitter failed on document #{number}"
        end
      }
    end

    def test_three_documents_chunked_with_policy_rejection_and_submitter_failure
      policy = ->(_document, number) { number != 2 }

      result = importer(policy: policy,
                        submitter: three_document_submitter).import(ChunkedReader.new(THREE_DOCUMENTS))

      assert_equal :halted, result.status
      assert_equal 3, result.next_document
      assert_equal [1], result.confirmed_documents
      assert_equal [2], result.rejected_documents
      assert_equal [1, 3], result.submitted_documents
      assert_equal 3, result.unconfirmed.document_number
      assert_equal :unconfirmed, result.unconfirmed.status
      assert_equal "submitter failed on document 3", result.error.message

      # The second document never reached the submitter, and the third reached
      # it only after the whole document was parsed.
      assert_equal [[1, { "name" => "first" }], [3, { "name" => "third" }]], @submitted
      assert_equal [:written], @markers

      # The rejected document is available without being submitted.
      assert_equal 2, result.rejected.first.document_number
      assert_not_predicate result.rejected.first, :submitted?
    end

    def test_replay_resumes_at_the_unconfirmed_document
      policy_calls = []
      policy = ->(_document, number) { policy_calls << number; number != 2 }
      first = importer(policy: policy,
                       submitter: three_document_submitter).import(ChunkedReader.new(THREE_DOCUMENTS))

      policy_calls.clear
      @submitted.clear
      @markers.clear
      second = importer(policy: policy,
                        submitter: three_document_submitter(fail_at: nil))
        .import(ChunkedReader.new(THREE_DOCUMENTS), resume_from: first.next_document)

      assert_equal :complete, second.status
      assert_equal [3], second.confirmed_documents
      assert_equal [3], second.submitted_documents
      assert_equal [1, 2], second.skipped.map(&:document_number)
      assert_equal [[3, { "name" => "third" }]], @submitted
      assert_equal [], @markers
      # Only the resumed document is handed to the policy again; skipped and
      # confirmed documents are not reconsidered.
      assert_equal [3], policy_calls

      # The confirmed document from the first pass is not sent again.
      refute_includes @submitted.map(&:first), 1
      # The rejected document is skipped without consulting the policy again.
      assert_equal 1, second.entries.count { |entry| entry.document_number == 2 }
    end

    def test_syntax_error_reports_incomplete_document_and_delays_later_content
      yaml = <<~YAML
        ---
        name: first
        ...
        ---
        name: second
        ...
        ---
        bad: `
        ...
        ---
        name: fourth
      YAML

      policy_calls = []
      policy = ->(_document, number) { policy_calls << number; true }
      result = importer(policy: policy).import(yaml)

      assert_equal :syntax_error, result.status
      assert_kind_of Psych::SyntaxError, result.error
      assert_equal [1, 2], result.confirmed_documents
      assert_equal 3, result.next_document
      assert_equal [3], result.incomplete.map(&:document_number)
      assert_equal [1, 2], policy_calls
      assert_equal [[1, { "name" => "first" }], [2, { "name" => "second" }]], @submitted
      # The document after the syntax error was never handed to the policy or
      # the submitter, so its content cannot arrive early.
      assert_equal 2, @submitted.length
      assert_equal 2, policy_calls.length
    end

    def test_syntax_error_inside_first_document_submits_nothing
      yaml = "---\nbad: `\n...\n---\nname: later\n"

      result = importer.import(yaml)

      assert_equal :syntax_error, result.status
      assert_equal [], result.confirmed_documents
      assert_equal [1], result.incomplete.map(&:document_number)
      assert_equal 1, result.next_document
      assert_equal [], @submitted
    end

    def test_without_policy_every_complete_document_is_submitted
      yaml = <<~YAML
        ---
        name: first
        ...
        ---
        name: second
        ...
        ---
        bad: `
      YAML

      result = importer(submitter: three_document_submitter(fail_at: nil)).import(yaml)

      assert_equal :syntax_error, result.status
      assert_equal [1, 2], result.confirmed_documents
      assert_equal [[1, { "name" => "first" }], [2, { "name" => "second" }]], @submitted
    end

    def test_submitter_error_is_settled_only_after_full_document
      seen = []
      submitter = ->(document, number) {
        seen << [number, document.to_ruby]
        raise "no" if number == 2
      }

      result = importer(submitter: submitter).import(ChunkedReader.new(THREE_DOCUMENTS))

      assert_equal :halted, result.status
      assert_equal [1], result.confirmed_documents
      assert_equal 2, result.unconfirmed.document_number
      assert_equal [[1, { "name" => "first" }], [2, { "name" => "second" }]], seen
      assert_equal 2, result.next_document
    end

    def test_invalid_resume_boundary
      assert_raise ArgumentError do
        importer.import(THREE_DOCUMENTS, resume_from: 0)
      end
    end
  end
end
