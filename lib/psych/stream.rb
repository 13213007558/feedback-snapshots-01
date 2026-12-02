# frozen_string_literal: true
module Psych
  ###
  # Psych::Stream is a streaming YAML emitter.  It writes a sequence of YAML
  # documents to an IO without buffering the whole stream.
  #
  # Here is an example use:
  #
  #   stream = Psych::Stream.new($stdout)
  #   stream.start
  #   stream.push({:foo => 'bar'})
  #   stream.finish
  #
  # Each document is converted in its own reference scope and then emitted to
  # +$stdout+ as soon as it is complete; the whole stream is never buffered.
  #
  # Psych::Stream#start will take a block and ensure that Psych::Stream#finish
  # is called, so you can do this form:
  #
  #   stream = Psych::Stream.new($stdout)
  #   stream.start do |em|
  #     em.push(:foo => 'bar')
  #   end
  #
  # Each document pushed with #push is serialized in its own reference scope.
  # Anchors and aliases, including circular references, are resolved inside
  # that document only: an object shared by two documents is emitted
  # independently in each one and an anchor registered for one document can
  # never be referenced from another.  A document that raises while being
  # converted is fully built before any of its events reach the stream
  # emitter, so the stream remains at a document boundary and the next
  # document can still be written.
  class Stream < Psych::Visitors::YAMLTree
    class Emitter < Psych::Emitter # :nodoc:
      def end_document implicit_end = !streaming?
        super
      end

      def streaming?
        true
      end
    end

    include Psych::Streaming
    extend Psych::Streaming::ClassMethods

    # Serialize +object+ as the next document in the stream.
    #
    # The document is built with a fresh YAMLTree and TreeBuilder, which gives
    # it a private anchor/alias registrar and keeps every document's reference
    # graph isolated.  Once the document has been converted completely, its
    # AST is replayed onto the long-lived stream emitter.  If conversion fails
    # (for example a custom +encode_with+ raises halfway through), no partial
    # document events are sent to the stream emitter.
    def push object
      start unless started?

      builder       = Psych::TreeBuilder.new
      document_tree = Psych::Visitors::YAMLTree.create(@options, builder)
      document_tree.push(object)

      document = builder.root.children.first
      # Streaming documents always carry an explicit document end marker.
      document.implicit_end = false

      Psych::Visitors::Emitter.new(@emitter).accept(document)

      self
    end
    alias :<< :push
  end
end
