# frozen_string_literal: true

module Loofah
  #
  #  Raised when a complete receipt is requested from a scrub run that did
  #  not finish cleanly, for example because a rule raised partway through.
  #
  class IncompleteReceipt < RuntimeError; end

  #
  #  A Receipt is structural evidence of what a series of scrubbers did to a
  #  document or fragment.
  #
  #  Receipts contain no node text and no attribute values. Each entry records
  #  only:
  #
  #  - the rule responsible for the action (nil for untouched nodes)
  #  - the action taken: :kept, :attribute_removed, or :removed
  #  - the tag name and the node's ordinal among same-tag elements in the input
  #  - the node's ordinal among same-tag elements in the output (nil if removed)
  #  - the attribute name, when an attribute was removed
  #
  #  Nodes are identified by their position in the input, so their identity
  #  survives structural changes (like unwrapping a container) that renumber
  #  the surrounding siblings.
  #
  #    recorder = Loofah::Receipt::Recorder.new(fragment)
  #    recorder.apply("unwrap-spans", unwrap_scrubber)
  #    recorder.apply("strip-ids", strip_scrubber)
  #    receipt = recorder.receipt
  #    receipt.entries.each { |entry| puts entry.to_h }
  #
  #  Alternatively, pass the recorder to scrub! as each rule is run:
  #
  #    fragment.scrub!(scrubber, receipt: recorder)
  #
  #  If a rule raises, the actions confirmed before the failure remain
  #  available via Recorder#entries, but Recorder#receipt raises
  #  Loofah::IncompleteReceipt because the run cannot be fully accounted for.
  #
  class Receipt
    #
    #  One structural action taken on one input node.
    #
    Entry = Struct.new(
      :rule,           # String name of the rule, or nil when no rule touched the node
      :action,         # :kept, :attribute_removed, or :removed
      :tag,            # tag name of the node
      :original_index, # ordinal among same-tag elements in the input
      :final_index,    # ordinal among same-tag elements in the output, nil if removed
      :attribute,      # name of the removed attribute, nil otherwise
      keyword_init: true
    ) do
      def kept?
        action == :kept
      end

      def removed?
        action == :removed
      end

      def attribute_removed?
        action == :attribute_removed
      end

      def to_h
        {
          rule: rule,
          action: action,
          tag: tag,
          original_index: original_index,
          final_index: final_index,
          attribute: attribute,
        }
      end
    end

    attr_reader :entries

    def initialize(entries)
      @entries = entries.freeze
    end

    def to_h
      { complete: true, entries: entries.map(&:to_h) }
    end

    #
    #  Records the actions of scrubbers applied to one document or fragment.
    #  Bind the recorder to the node before any rule runs so that node
    #  identity is anchored to the input.
    #
    class Recorder
      ID_IVAR = :@__loofah_receipt_id # :nodoc:

      attr_reader :node, :error

      def initialize(node)
        @node = node
        @infos = {} # id => {tag:, original_index:}
        @records = [] # confirmed actions, in the order their rules ran
        @failed = false
        @error = nil
        @rule_count = 0
        @pending_name = nil
        tag_input_nodes
      end

      #
      #  Run +scrubber+ on the bound node, recording its actions under +name+.
      #  Returns the bound node, like scrub! does.
      #
      def apply(name, scrubber)
        @pending_name = name.to_s
        @node.scrub!(scrubber, receipt: self)
      ensure
        @pending_name = nil
      end

      #
      #  Called by ScrubBehavior::Node#scrub! when a receipt recorder is
      #  passed. Yields to perform the traversal, then records what changed.
      #
      def record(scrubber) # :nodoc:
        if @failed
          raise IncompleteReceipt, "cannot apply more rules: #{@error.class} already aborted this run"
        end

        @rule_count += 1
        rule = @pending_name || default_rule_name(scrubber)
        before = attribute_snapshot
        begin
          yield
        rescue Exception => error # rubocop:disable Lint/RescueException
          @failed = true
          @error = error
          raise
        end
        record_actions(rule, before)
        @node
      end

      #
      #  The actions confirmed so far. Available even after a rule has
      #  failed, so partial runs can still be reviewed.
      #
      def entries
        build_entries(include_kept: false)
      end

      def complete?
        !@failed
      end

      #
      #  The receipt for the whole run, including :kept entries for input
      #  nodes no rule touched. Raises Loofah::IncompleteReceipt if any rule
      #  aborted the run.
      #
      def receipt
        if @failed
          raise IncompleteReceipt, "run aborted by #{@error.class}: no complete receipt can be issued"
        end

        Receipt.new(build_entries(include_kept: true))
      end

      private

      def tag_input_nodes
        counters = Hash.new(0)
        each_element do |element|
          id = @infos.length
          element.instance_variable_set(ID_IVAR, id)
          @infos[id] = { tag: element.name, original_index: counters[element.name] }
          counters[element.name] += 1
        end
      end

      def each_element(&block)
        return enum_for(:each_element) unless block_given?

        roots = case @node
        when Nokogiri::XML::Document
          @node.root ? [@node.root] : []
        when Nokogiri::XML::DocumentFragment
          @node.children.to_a
        else
          [@node]
        end
        roots.each { |root| walk_elements(root, &block) }
      end

      # pre-order traversal; Nokogiri's Node#traverse is post-order
      def walk_elements(node, &block)
        yield node if node.element?
        node.children.each { |child| walk_elements(child, &block) }
      end

      def tracked_elements
        each_element.filter_map do |element|
          id = element.instance_variable_get(ID_IVAR)
          [id, element] if id
        end.to_h
      end

      def attribute_snapshot
        tracked_elements.transform_values { |element| element.attribute_nodes.map(&:name) }
      end

      def record_actions(rule, before)
        present = attribute_snapshot
        before.each do |id, names|
          info = @infos[id]
          if present.key?(id)
            (names - present[id]).each do |attribute|
              @records << {
                id: id, rule: rule, action: :attribute_removed,
                tag: info[:tag], original_index: info[:original_index], attribute: attribute
              }
            end
          else
            @records << {
              id: id, rule: rule, action: :removed,
              tag: info[:tag], original_index: info[:original_index], attribute: nil
            }
          end
        end
      end

      def final_indices
        indices = {}
        counters = Hash.new(0)
        each_element do |element|
          index = counters[element.name]
          counters[element.name] += 1
          id = element.instance_variable_get(ID_IVAR)
          indices[id] = index if id
        end
        indices
      end

      def build_entries(include_kept:)
        finals = final_indices
        entries = @records.map do |record|
          Entry.new(
            rule: record[:rule],
            action: record[:action],
            tag: record[:tag],
            original_index: record[:original_index],
            final_index: finals[record[:id]],
            attribute: record[:attribute]
          )
        end
        if include_kept
          touched = @records.map { |record| record[:id] }.uniq
          @infos.each do |id, info|
            next if touched.include?(id) || !finals.key?(id)

            entries << Entry.new(
              rule: nil, action: :kept, tag: info[:tag],
              original_index: info[:original_index], final_index: finals[id]
            )
          end
        end
        entries
      end

      def default_rule_name(scrubber)
        name = scrubber.class.name unless scrubber.instance_of?(Loofah::Scrubber)
        name || "rule_#{@rule_count}"
      end
    end
  end
end
