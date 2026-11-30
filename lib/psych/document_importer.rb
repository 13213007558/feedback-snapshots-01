# frozen_string_literal: true
require_relative 'handlers/document_stream'
require_relative 'parser'
require_relative 'syntax_error'

module Psych
  ###
  # Imports a YAML stream one document at a time.  A document is handed to the
  # policy only after its closing event has been parsed, and only a document
  # accepted by the policy is handed to the submitter.
  #
  # Every document that the importer examines gets a one-based document
  # number.  The returned Result records whether the document was skipped,
  # rejected, confirmed, or left unconfirmed by a submitter error.
  #
  # When the submitter raises, importing stops and Result#next_document points
  # at the first document that is not settled.  Passing that number back as
  # +resume_from+ continues on the same document boundary without submitting
  # confirmed or rejected documents again.
  #
  # Example:
  #
  #   importer = Psych::DocumentImporter.new(
  #     policy: ->(document, number) { number != 2 },
  #     submitter: ->(document, number) { submit document.to_ruby }
  #   )
  #
  #   result = importer.import(File.open("configs.yml", "r"))
  #   result.confirmed_documents # => [1]
  #   result.next_document       # => 3
  #
  #   retry_result = importer.import(File.open("configs.yml", "r"),
  #                                 resume_from: result.next_document)
  #
  class DocumentImporter
    ###
    # Wraps a document and its one-based number before passing it to a
    # callback that accepts a single argument.
    class Document
      attr_reader :document_number, :node

      def initialize document_number, node
        @document_number = document_number
        @node = node
      end

      def to_ruby **kwargs
        node.to_ruby(**kwargs)
      end

      def yaml
        node.yaml
      end

      def method_missing name, *args, **kwargs, &block
        return super unless node.respond_to?(name)
        node.public_send(name, *args, **kwargs, &block)
      end

      def respond_to_missing? name, include_private = false
        node.respond_to?(name, include_private) || super
      end

      alias number document_number

      def == other
        other.is_a?(Document) ? node == other.node : node == other
      end
    end

    ###
    # The outcome of one document.  +status+ is one of :confirmed, :rejected,
    # :skipped, :unconfirmed, :incomplete, or :pending.
    class Entry
      attr_reader :document_number, :status, :document, :error
      attr_writer :status, :error, :submitted

      def initialize document_number, status, document = nil, error = nil
        @document_number = document_number
        @status = status
        @document = document
        @error = error
        @submitted = false
      end

      def confirmed?
        status == :confirmed
      end

      def rejected?
        status == :rejected
      end

      def skipped?
        status == :skipped
      end

      def unconfirmed?
        status == :unconfirmed
      end

      def incomplete?
        status == :incomplete
      end

      def submitted?
        @submitted
      end

      alias number document_number
    end

    ###
    # The outcome of an import.  +status+ is :complete when the stream ended
    # normally, :halted when the submitter raised, and :syntax_error when
    # parsing stopped at a malformed document.
    class Result
      attr_reader :status, :entries, :error, :next_document

      def initialize status, entries, error = nil, next_document = 1
        @status = status
        @entries = entries
        @error = error
        @next_document = next_document
      end

      def complete?
        status == :complete
      end

      def halted?
        status == :halted
      end

      def syntax_error?
        status == :syntax_error
      end

      def confirmed
        entries.select(&:confirmed?)
      end

      def rejected
        entries.select(&:rejected?)
      end

      def skipped
        entries.select(&:skipped?)
      end

      def unconfirmed
        entries.find(&:unconfirmed?)
      end

      def unconfirmed_documents
        @entries.select(&:unconfirmed?).map(&:document_number)
      end

      def confirmed_count
        confirmed.length
      end

      def incomplete
        entries.select(&:incomplete?)
      end

      def submitted
        entries.select(&:submitted?)
      end

      def confirmed_documents
        confirmed.map(&:document_number)
      end

      def rejected_documents
        rejected.map(&:document_number)
      end

      def submitted_documents
        submitted.map(&:document_number)
      end
    end

    class Handler < Psych::Handlers::DocumentStream # :nodoc:
      def initialize importer
        super() { |document| importer.finish_document document }
        @importer = importer
      end

      def start_document version, tag_directives, implicit
        @importer.start_document
        super
      end

      def end_document implicit_end = !streaming?
        super
        @importer.end_document
      end
    end

    def self.callback object
      arity = object.respond_to?(:arity) ? object.arity : 0
      return object if arity == 2 || arity < 0
      ->(document, number) { object.call(Document.new(number, document)) }
    end

    # +policy+ receives +document+ and +document_number+ and returns a truthy
    # value to submit the document or a falsey value to skip it.  When
    # +policy+ is nil every document is accepted.  A one-argument callable
    # receives a Document instead.
    #
    # +submitter+ receives +document+ and +document_number+ only after the
    # entire document has been parsed and accepted by the policy.  A
    # StandardError raised by the submitter stops the import and marks that
    # document as unconfirmed.  A one-argument callable receives a Document
    # instead.
    #
    # +resume_from+ is the one-based number of the first document to examine.
    # Documents before it are parsed as part of the stream but are not passed
    # to the policy or the submitter, and are recorded as :skipped.
    def initialize policy: nil, submitter:
      raise ArgumentError, "submitter must respond to call" unless submitter.respond_to?(:call)
      if policy && !policy.respond_to?(:call)
        raise ArgumentError, "policy must respond to call"
      end

      @policy = policy && self.class.callback(policy)
      @submitter = self.class.callback(submitter)
    end

    def import source, filename: nil, resume_from: 1
      unless resume_from.is_a?(Integer) && resume_from >= 1
        raise ArgumentError, "resume_from must be a positive integer"
      end

      reset resume_from

      catch @stop do
        parser = Psych::Parser.new Handler.new(self)
        begin
          parser.parse source, filename
        rescue Psych::SyntaxError => error
          syntax_error error
        end
        nil
      end

      next_document = @next_document || @document_number + 1
      Result.new @status, @entries, @error, next_document
    end

    def start_document
      @document_number += 1
      @document_open = true
    end

    def finish_document document
      number = @document_number

      if number < @resume_from
        add_entry Entry.new(number, :skipped, document)
        return
      end

      if @policy && !@policy.call(document, number)
        add_entry Entry.new(number, :rejected, document)
        return
      end

      entry = add_entry Entry.new(number, :pending, document)
      entry.submitted = true

      begin
        @submitter.call(document, number)
      rescue StandardError => error
        entry.status = :unconfirmed
        entry.error = error
        @error = error
        @status = :halted
        @next_document = number
        throw @stop
      end

      entry.status = :confirmed
    end

    def end_document
      @document_open = false
    end

    private

    def reset resume_from
      @resume_from = resume_from
      @entries = []
      @document_number = 0
      @document_open = false
      @status = :complete
      @error = nil
      @next_document = nil
      @stop = Object.new
    end

    def add_entry entry
      @entries << entry
      entry
    end

    def syntax_error error
      @error = error
      @status = :syntax_error

      if @document_open
        add_entry Entry.new(@document_number, :incomplete, nil, error)
        @next_document = @document_number
      else
        @next_document = @document_number + 1
      end
    end
  end
end
