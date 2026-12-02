# frozen_string_literal: true
require_relative 'helper'

module Psych
  class TestStream < TestCase
    [
      [Psych::Nodes::Alias, :alias?],
      [Psych::Nodes::Document, :document?],
      [Psych::Nodes::Mapping, :mapping?],
      [Psych::Nodes::Scalar, :scalar?],
      [Psych::Nodes::Sequence, :sequence?],
      [Psych::Nodes::Stream, :stream?],
    ].each do |klass, block|
      define_method :"test_predicate_#{block}" do
        rb = Psych.parse_stream("---\n- foo: bar\n- &a !!str Anchored\n- *a")
        nodes = rb.grep(klass)
        assert_operator nodes.length, :>, 0
        assert_equal nodes, rb.find_all(&block)
      end
    end

    def test_parse_partial
      rb = Psych.parse("--- foo\n...\n--- `").to_ruby
      assert_equal 'foo', rb
    end

    def test_load_partial
      rb = Psych.load("--- foo\n...\n--- `")
      assert_equal 'foo', rb
    end

    def test_parse_stream_yields_documents
      list = []
      Psych.parse_stream("--- foo\n...\n--- bar") do |doc|
        list << doc.to_ruby
      end
      assert_equal %w{ foo bar }, list
    end

    def test_parse_stream_break
      list = []
      Psych.parse_stream("--- foo\n...\n--- `") do |doc|
        list << doc.to_ruby
        break
      end
      assert_equal %w{ foo }, list
    end

    def test_load_stream_yields_documents
      list = []
      Psych.load_stream("--- foo\n...\n--- bar") do |ruby|
        list << ruby
      end
      assert_equal %w{ foo bar }, list
    end

    def test_safe_load_stream_yields_documents
      list = []
      Psych.safe_load_stream("--- foo\n...\n--- bar") do |ruby|
        list << ruby
      end
      assert_equal %w{ foo bar }, list
    end

    def test_load_stream_break
      list = []
      Psych.load_stream("--- foo\n...\n--- `") do |ruby|
        list << ruby
        break
      end
      assert_equal %w{ foo }, list
    end

    def test_explicit_documents
      io     = StringIO.new
      stream = Psych::Stream.new(io)
      stream.start
      stream.push({ 'foo' => 'bar' })

      assert !stream.finished?, 'stream not finished'
      stream.finish
      assert stream.finished?, 'stream finished'

      assert_match(/^---/, io.string)
      assert_match(/\.\.\.$/, io.string)
    end

    def test_start_takes_block
      io     = StringIO.new
      stream = Psych::Stream.new(io)
      stream.start do |emitter|
        emitter.push({ 'foo' => 'bar' })
      end

      assert stream.finished?, 'stream finished'
      assert_match(/^---/, io.string)
      assert_match(/\.\.\.$/, io.string)
    end

    def test_no_backreferences
      io     = StringIO.new
      stream = Psych::Stream.new(io)
      stream.start do |emitter|
        x = { 'foo' => 'bar' }
        emitter.push x
        emitter.push x
      end

      assert stream.finished?, 'stream finished'
      assert_match(/^---/, io.string)
      assert_match(/\.\.\.$/, io.string)
      assert_equal 2, io.string.scan('---').length
      assert_equal 2, io.string.scan('...').length
      assert_equal 2, io.string.scan('foo').length
      assert_equal 2, io.string.scan('bar').length
    end

    # A conversion that only exposes a registered allow-list of fields.
    class PublicRecordView
      REGISTERED_FIELDS = %w[id name public_note].freeze

      def initialize(record)
        @record = record
      end

      def encode_with(coder)
        coder.tag = '!test/public-record'
        coder.map = REGISTERED_FIELDS.each_with_object({}) do |field, map|
          map[field] = @record[field]
        end
      end
    end

    # A custom conversion that fails after starting to write its map.
    class FailingConversion
      def encode_with(coder)
        coder.tag = '!test/failing-record'
        coder.map = { 'stage' => 'partial', 'written' => true }
        raise RuntimeError, 'custom conversion failed midway'
      end
    end

    def write_stream(*documents)
      io     = StringIO.new
      stream = Psych::Stream.new(io)
      stream.start
      documents.each { |document| stream.push document }
      stream.finish
      io.string
    end

    # Returns [[defined_anchors, alias_anchors], ...] for every document.
    def anchors_by_document(yaml)
      Psych.parse_stream(yaml).children.map do |document|
        defined = document.each
          .select { |node| node.respond_to?(:anchor) && !node.is_a?(Psych::Nodes::Alias) && node.anchor }
          .map(&:anchor)
        used = document.grep(Psych::Nodes::Alias).map(&:anchor)
        [defined, used]
      end
    end

    def test_stream_keeps_aliases_and_cycles_within_document
      shared = { 'id' => 1, 'name' => 'shared', 'secret' => 'internal' }
      cycle  = { 'label' => 'chain' }
      cycle['self'] = cycle

      internal = {
        'doc'           => 'internal',
        'subject'       => shared,
        'subject_again' => shared,
        'cycle'         => cycle
      }
      # The public document references the very same Ruby object.
      public = { 'doc' => 'public', 'subject' => shared }

      yaml = write_stream(internal, public)

      assert_match(/subject: &1/, yaml)
      assert_match(/subject_again: \*1/, yaml)
      assert_match(/cycle: &2/, yaml)
      assert_match(/self: \*2/, yaml)

      # Every alias must resolve to an anchor defined in its own document;
      # the shared object across documents must not become a cross-doc alias.
      per_document = anchors_by_document(yaml)
      assert_equal 2, per_document.length
      internal_defined, internal_used = per_document[0]
      assert_includes internal_defined, '1'
      assert_includes internal_defined, '2'
      assert_equal %w[1 2], internal_used.sort
      public_defined, public_used = per_document[1]
      assert_empty public_used
      assert_empty public_defined

      # The second document re-emits the shared object as a full document-local
      # mapping instead of referencing the anchor from the first document.
      assert_match(/^---\ndoc: public\nsubject:\n  id: 1\n  name: shared\n  secret: internal\n\.\.\.$/,
                   yaml)

      documents = Psych.load_stream(yaml)
      assert_equal %w[internal public], documents.map { |doc| doc['doc'] }

      internal_doc = documents[0]
      assert_same internal_doc['subject'], internal_doc['subject_again']
      assert_same internal_doc['cycle'], internal_doc['cycle']['self']
      assert_equal shared, documents[1]['subject']
      assert !internal_doc['subject'].equal?(documents[1]['subject'])
    end

    def test_stream_readback_matches_single_document_dump
      item = { 'id' => 9, 'name' => 'item' }
      document = { 'report' => 'internal', 'item' => item, 'item_copy' => item }

      single_yaml   = Psych.dump(document)
      single_loaded = Psych.unsafe_load(single_yaml)

      yaml          = write_stream(document)
      stream_loaded = Psych.load_stream(yaml).first

      assert_equal single_loaded, stream_loaded
      assert_same stream_loaded['item'], stream_loaded['item_copy']

      single_ast = Psych.parse(single_yaml)
      stream_ast = Psych.parse_stream(yaml).children.first
      assert_equal single_ast.grep(Psych::Nodes::Alias).map(&:anchor),
                   stream_ast.grep(Psych::Nodes::Alias).map(&:anchor)
    end

    def test_stream_public_document_only_exposes_registered_fields
      record = {
        'id'          => 42,
        'name'        => 'ledger-item',
        'secret'      => 'INTERNAL-SECRET',
        'public_note' => 'visible note'
      }
      internal = { 'doc' => 'internal-report', 'record' => record, 'record_again' => record }
      public   = { 'doc' => 'public-report', 'record' => PublicRecordView.new(record) }

      yaml = write_stream(internal, public)

      assert_includes yaml, 'INTERNAL-SECRET'
      assert_match(/!test\/public-record\n  id: 42\n  name: ledger-item\n  public_note: visible note/, yaml)
      # Nothing after the public conversion tag may carry the internal secret.
      assert_not_match(/!test\/public-record.*INTERNAL-SECRET/m, yaml)

      documents = Psych.load_stream(yaml)
      internal_doc, public_doc = documents
      assert_same internal_doc['record'], internal_doc['record_again']
      assert_equal 'INTERNAL-SECRET', internal_doc['record']['secret']

      public_record = public_doc['record']
      assert_equal %w[id name public_note], public_record.keys.sort
      assert_equal(
        { 'id' => 42, 'name' => 'ledger-item', 'public_note' => 'visible note' },
        public_record
      )
      assert !public_doc.inspect.include?('INTERNAL-SECRET')
    end

    def test_stream_continues_after_failed_custom_conversion
      internal = { 'doc' => 'internal-report', 'ok' => true }
      failing  = { 'doc' => 'flaky-report', 'item' => FailingConversion.new }
      after    = { 'doc' => 'after-failure', 'recovered' => true, 'seq' => 9 }

      io     = StringIO.new
      stream = Psych::Stream.new(io)
      stream.start
      stream.push(internal)

      error = assert_raise(RuntimeError) { stream.push(failing) }
      assert_equal 'custom conversion failed midway', error.message

      stream.push(after)
      stream.finish
      assert stream.finished?

      yaml = io.string
      # The failed document was built in isolation and never reached the stream.
      assert_not_include yaml, 'flaky-report'
      assert_not_include yaml, 'failing-record'
      assert_not_include yaml, 'partial'
      assert_includes yaml, 'after-failure'

      documents = Psych.load_stream(yaml)
      assert_equal %w[internal-report after-failure], documents.map { |doc| doc['doc'] }
      assert_equal after, documents.last
    end

    def test_independent_stream_after_failure_writes_clean_document
      failing = { 'item' => FailingConversion.new }

      bad_io = StringIO.new
      bad_stream = Psych::Stream.new(bad_io)
      bad_stream.start
      assert_raise(RuntimeError) { bad_stream.push(failing) }
      bad_stream.finish

      good_io = StringIO.new
      good_stream = Psych::Stream.new(good_io)
      good_stream.start do |emitter|
        emitter.push({ 'doc' => 'fresh-stream', 'clean' => true })
      end

      assert good_stream.finished?
      assert_equal({ 'doc' => 'fresh-stream', 'clean' => true },
                   Psych.load_stream(good_io.string).first)
    end

    def test_dump_stream_scopes_registrar_per_document
      shared = { 'id' => 1, 'secret' => 'internal' }
      first  = { 'doc' => 'internal', 'subject' => shared, 'subject_again' => shared }
      second = { 'doc' => 'public', 'subject' => shared }

      yaml = Psych.dump_stream(first, second)

      per_document = anchors_by_document(yaml)
      assert_equal 2, per_document.length
      assert_equal %w[1], per_document[0][1]
      assert_empty per_document[1][1]
      assert_match(/^---\ndoc: public\nsubject:\n  id: 1\n  secret: internal\n$/, yaml)

      documents = Psych.load_stream(yaml)
      assert_same documents[0]['subject'], documents[0]['subject_again']
      assert_equal shared, documents[1]['subject']
    end
  end
end
