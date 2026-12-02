# frozen_string_literal: true

require_relative "instruction"

module REXML
  # Node-unit selection policy for selective XML writing.
  #
  # A NodeSelection is consulted while a formatter walks the document
  # tree, once for every node in document order.  Nodes for which
  # #keep? returns a falsey value are skipped by the writer.  Selection
  # is read-only: the source tree is never modified, so a failed write
  # or a selective write leaves the tree fully editable.
  #
  # The fixed publication convention used by a slim reader keeps the
  # XML declaration, the document type, the root element and every
  # other node (comments, mixed text, CDATA and child elements) in
  # their original order, and propagates only processing instructions
  # whose target is registered:
  #
  #   selection = REXML::NodeSelection.new(%w[docpub])
  #   document.write(:output => output, :selection => selection)
  #
  # The same policy object can be attached to any formatter, including
  # REXML::Formatters::Default and REXML::Formatters::Pretty with
  # +compact = true+, so the selection rule stays identical when the
  # caller switches formatting styles:
  #
  #   formatter = REXML::Formatters::Pretty.new(2)
  #   formatter.compact = true
  #   formatter.selection = selection
  #   formatter.write(document, output)
  #
  # A custom predicate provides arbitrary node-unit selection:
  #
  #   selection = REXML::NodeSelection.new { |node|
  #     !node.is_a?(REXML::Comment)
  #   }
  class NodeSelection
    # Processing-instruction targets that are kept.  +nil+ means that
    # every processing instruction is kept.
    attr_reader :pi_targets

    # Creates a node selection policy.
    #
    # +targets+::
    #   Optional String or Array of Strings naming the processing
    #   instruction targets that are propagated.  Processing
    #   instructions with any other target are skipped.  When omitted
    #   or +nil+, all processing instructions are kept.  The same
    #   list may be supplied as the +pi_targets:+ keyword.
    # &predicate+::
    #   Optional callable invoked with each visited node.  Return
    #   +false+ (or any falsey value) to skip the node.  When both
    #   target filtering and a predicate are supplied, a node is kept
    #   only when both rules accept it.
    def initialize(targets = nil, pi_targets: nil, &predicate)
      targets ||= pi_targets
      @pi_targets = normalize_targets(targets)
      @predicate = predicate
    end

    # The fixed slim/publication convention: only processing
    # instructions with one of +targets+ propagate; every other node
    # kind is retained in document order.
    def self.for_pi_targets(targets)
      new(targets)
    end

    # Returns +true+ when +node+ must be written.
    def keep?(node)
      if @predicate && !@predicate.call(node)
        return false
      end
      return true unless node.is_a?(Instruction)
      @pi_targets.nil? || @pi_targets.include?(node.target)
    end

    alias selected? keep?

    # Coerces +selection+ into a NodeSelection or +nil+.
    #
    # Accepts:
    # - +nil+: no selection (every node is written, preserving the
    #   historical output).
    # - a NodeSelection: returned as-is.
    # - a Proc: used as the node predicate.
    # - any object responding to #keep?: used as the policy directly.
    def self.coerce(selection)
      return nil if selection.nil?
      return selection if selection.is_a?(NodeSelection)
      return new(&selection) if selection.is_a?(Proc)
      if selection.respond_to?(:keep?)
        selection
      else
        raise ArgumentError,
              "selection must be a REXML::NodeSelection, a Proc, " \
              "or an object responding to #keep?; got #{selection.inspect}"
      end
    end

    private

    def normalize_targets(targets)
      return nil if targets.nil?
      list = Array(targets).dup
      list.each do |target|
        unless target.is_a?(String)
          raise ArgumentError,
                "processing-instruction targets must be Strings: " \
                "#{target.inspect}"
        end
      end
      list.freeze
    end
  end
end
