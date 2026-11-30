# frozen_string_literal: true

require "helper"

class UnitTestReceipt < Loofah::TestCase
  # the same tag (<span>) appears five times; the middle one is a container
  # whose unwrapping renumbers its children among the surviving spans.
  FRAGMENT = <<~HTML.gsub(/\s+/, " ")
    <div>
      <span class="keep">SENSITIVE-TEXT-1</span>
      <span class="wrap">
        <span class="drop">SENSITIVE-TEXT-2</span>
        <span class="stay">SENSITIVE-TEXT-3</span>
      </span>
      <span class="modify" title="SENSITIVE-VALUE">SENSITIVE-TEXT-4</span>
    </div>
  HTML

  def unwrap_middle_rule
    Loofah::Scrubber.new do |node|
      node.replace(node.children) if node.name == "span" && node["class"] == "wrap"
    end
  end

  def drop_moved_child_rule
    Loofah::Scrubber.new do |node|
      node.remove if node.name == "span" && node["class"] == "drop"
    end
  end

  def strip_title_rule
    Loofah::Scrubber.new do |node|
      node.remove_attribute("title") if node.name == "span" && node.key?("title")
    end
  end

  def scrubbed_recorder
    fragment = Loofah.fragment(FRAGMENT)
    recorder = Loofah::Receipt::Recorder.new(fragment)
    recorder.apply("unwrap-middle", unwrap_middle_rule)
    recorder.apply("drop-moved-child", drop_moved_child_rule)
    recorder.apply("strip-title", strip_title_rule)
    recorder
  end

  def find_entry(entries, action:, original_index:, tag: "span")
    entries.find do |entry|
      entry.action == action && entry.tag == tag && entry.original_index == original_index
    end
  end

  context "a run of several rules over repeated same-tag nodes" do
    before do
      @recorder = scrubbed_recorder
      @receipt = @recorder.receipt
    end

    it "applies all the rules to the fragment" do
      assert_equal(
        '<div> <span class="keep">SENSITIVE-TEXT-1</span> ' \
        '<span class="stay">SENSITIVE-TEXT-3</span> ' \
        '<span class="modify">SENSITIVE-TEXT-4</span> </div>',
        @recorder.node.to_s.gsub(/\s+/, " ").strip
      )
    end

    it "is complete" do
      assert_predicate @recorder, :complete?
    end

    it "traces the unwrapped container to its original index and rule" do
      entry = find_entry(@receipt.entries, action: :removed, original_index: 1)

      refute_nil entry
      assert_equal "unwrap-middle", entry.rule
      assert_predicate entry, :removed?
      assert_nil entry.final_index
    end

    it "traces the moved-then-removed child to its original index and rule" do
      entry = find_entry(@receipt.entries, action: :removed, original_index: 2)

      refute_nil entry
      assert_equal "drop-moved-child", entry.rule
      assert_nil entry.final_index
    end

    it "traces the attribute loss to its original index, final position, and rule" do
      entry = find_entry(@receipt.entries, action: :attribute_removed, original_index: 4)

      refute_nil entry
      assert_equal "strip-title", entry.rule
      assert_equal "title", entry.attribute
      assert_predicate entry, :attribute_removed?
      assert_equal 2, entry.final_index
    end

    it "keeps the identity of renumbered survivors" do
      kept = find_entry(@receipt.entries, action: :kept, original_index: 0)
      moved = find_entry(@receipt.entries, action: :kept, original_index: 3)

      refute_nil kept
      refute_nil moved
      assert_nil kept.rule
      assert_equal 0, kept.final_index
      # the child of the unwrapped container is renumbered but still traceable
      assert_equal 1, moved.final_index
    end

    it "records non-repeated tags too" do
      entry = find_entry(@receipt.entries, action: :kept, original_index: 0, tag: "div")

      refute_nil entry
      assert_equal 0, entry.final_index
    end

    it "contains no node text or attribute values" do
      serialized = @receipt.to_h.inspect

      refute_includes serialized, "SENSITIVE-TEXT"
      refute_includes serialized, "SENSITIVE-VALUE"
    end
  end

  context "a rule that raises partway through" do
    before do
      @fragment = Loofah.fragment(FRAGMENT)
      @recorder = Loofah::Receipt::Recorder.new(@fragment)
      @recorder.apply("unwrap-middle", unwrap_middle_rule)

      visited = 0
      boom = Loofah::Scrubber.new do |_node|
        visited += 1
        raise "boom" if visited == 2
      end
      assert_raises(RuntimeError) { @recorder.apply("boom", boom) }
    end

    it "is not complete" do
      refute_predicate @recorder, :complete?
    end

    it "keeps the confirmed actions reviewable" do
      entry = find_entry(@recorder.entries, action: :removed, original_index: 1)

      refute_nil entry
      assert_equal "unwrap-middle", entry.rule
    end

    it "cannot issue a complete receipt" do
      assert_raises(Loofah::IncompleteReceipt) { @recorder.receipt }
    end

    it "refuses further rules" do
      assert_raises(Loofah::IncompleteReceipt) do
        @recorder.apply("too-late", strip_title_rule)
      end
    end
  end

  context "scrub! return values" do
    it "returns the existing content type without a receipt" do
      fragment = Loofah.fragment("<span>hello</span>")

      assert_same fragment, fragment.scrub!(:prune)
      assert_instance_of Loofah::HTML4::DocumentFragment, fragment.scrub!(:prune)
    end

    it "returns the same content type with a receipt recorder" do
      fragment = Loofah.fragment("<span>hello</span>")
      recorder = Loofah::Receipt::Recorder.new(fragment)

      assert_same fragment, fragment.scrub!(:prune, receipt: recorder)
    end

    it "auto-names rules recorded through scrub!" do
      fragment = Loofah.fragment(FRAGMENT)
      recorder = Loofah::Receipt::Recorder.new(fragment)
      fragment.scrub!(unwrap_middle_rule, receipt: recorder)

      entry = find_entry(recorder.entries, action: :removed, original_index: 1)

      refute_nil entry
      assert_equal "rule_1", entry.rule
    end
  end
end
