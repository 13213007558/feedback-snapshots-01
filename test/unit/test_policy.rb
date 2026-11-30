# frozen_string_literal: true

require "helper"

class UnitTestPolicy < Loofah::TestCase
  POLICY_HTML = <<~HTML
    <article class="desktop">
      <p id="lede" style="color:red;background-image:url(http://example.com/x)">
        body <a href="http://example.com/" target="_blank">link</a>
        <img src="http://example.com/x.png" alt="picture">
        <script>alert(1)</script>
      </p>
    </article>
  HTML

  def strict_policy
    @strict_policy ||= Loofah::HTML5::Policy.new(
      allowed_elements: ["article", "p", "a"],
      allowed_attributes: ["class", "id", "href"],
    )
  end

  context "Loofah::HTML5::Policy" do
    it "defaults every rule set to the built-in safelist" do
      policy = Loofah::HTML5::Policy.new

      assert_includes policy.allowed_elements, "p"
      assert_includes policy.allowed_elements, "svg"
      assert_includes policy.allowed_attributes, "href"
      assert_includes policy.allowed_protocols, "https"
    end

    it "downcases the members of every rule set and freezes the policy" do
      policy = Loofah::HTML5::Policy.new(allowed_elements: ["P"], allowed_attributes: ["HREF"])

      assert policy.allowed_element?("p")
      assert policy.allowed_attribute?("href")
      assert_predicate policy, :frozen?
    end

    it "keeps structural elements allowed outside the element rule set" do
      policy = Loofah::HTML5::Policy.new(allowed_elements: ["p"])

      assert policy.allowed_element?("html")
      assert policy.allowed_element?("head")
      assert policy.allowed_element?("body")
      refute policy.allowed_element?("article")
    end

    it "derives a new policy with #with without mutating the original" do
      derived = strict_policy.with(allowed_attributes: ["href"])

      assert_includes strict_policy.allowed_attributes, "class"
      refute_includes derived.allowed_attributes, "class"
      assert_equal strict_policy.allowed_elements, derived.allowed_elements
    end

    it "rejects objects that are not policies" do
      assert_raises(ArgumentError) do
        Loofah::HTML5::Policy.resolve("strict")
      end
    end
  end

  context "binding a policy at parse time" do
    it "binds the policy to a document and its nodes" do
      doc = Loofah.html5_document(POLICY_HTML, policy: strict_policy)

      assert_same strict_policy, doc.scrub_policy
      assert_same strict_policy, doc.at_css("p").document.scrub_policy
    end

    it "binds the policy to a fragment and its document" do
      fragment = Loofah.html5_fragment(POLICY_HTML, policy: strict_policy)

      assert_same strict_policy, fragment.scrub_policy
      assert_same strict_policy, fragment.document.scrub_policy
    end

    it "binds the policy to a fragment parsed against a context node" do
      context = Loofah.html5_document("<table><tbody><tr></tr></tbody></table>").at_css("tr")
      fragment = Loofah.html5_fragment("<td>cell</td>", context: context, policy: strict_policy)

      assert_same strict_policy, fragment.scrub_policy
      assert_same strict_policy, fragment.document.scrub_policy
      fragment.scrub!(:strip)
      assert_equal "cell", fragment.to_s
    end

    it "keeps a document's own policy when a plain fragment is parsed separately" do
      document = Loofah.html5_document("<p>x</p>", policy: strict_policy)
      fragment = Loofah.html5_fragment("<p>x</p>")

      assert_same Loofah::HTML5::Policy.default, fragment.scrub_policy
      refute_same document.scrub_policy, fragment.scrub_policy
    end

    it "binds a separate policy to document and fragment entry points" do
      desktop = Loofah.html5_document(POLICY_HTML, policy: strict_policy)
      email = Loofah.html5_fragment(POLICY_HTML, policy: Loofah::HTML5::Policy.new(
        allowed_elements: ["p", "a"],
        allowed_attributes: ["href"],
      ))

      refute_same desktop.scrub_policy, email.scrub_policy
      assert_includes desktop.scrub_policy.allowed_elements, "article"
      refute_includes email.scrub_policy.allowed_elements, "article"
    end

    it "defaults to the shared default policy" do
      doc = Loofah.html5_document("<p>x</p>")

      assert_same Loofah::HTML5::Policy.default, doc.scrub_policy
    end

    it "passes the policy through every parse shortcut" do
      policy = strict_policy
      builders = [
        -> { Loofah.html4_document("<p class='c'>x</p>", policy: policy) },
        -> { Loofah.html4_fragment("<p class='c'>x</p>", policy: policy) },
        -> { Loofah.scrub_html4_document("<p class='c'>x</p>", :strip, policy: policy) },
        -> { Loofah.scrub_html4_fragment("<p class='c'>x</p>", :strip, policy: policy) },
      ]
      if Loofah.html5_support?
        builders += [
          -> { Loofah.html5_document("<p class='c'>x</p>", policy: policy) },
          -> { Loofah.html5_fragment("<p class='c'>x</p>", policy: policy) },
          -> { Loofah.scrub_html5_document("<p class='c'>x</p>", :strip, policy: policy) },
          -> { Loofah.scrub_html5_fragment("<p class='c'>x</p>", :strip, policy: policy) },
        ]
      end

      builders.each do |build|
        object = build.call
        assert_same policy, object.scrub_policy
      end
    end

    it "applies a document policy supplied to the scrub shortcuts" do
      result = Loofah.scrub_html5_document(POLICY_HTML, :strip, policy: strict_policy)

      refute_includes result.xpath("/html/body").inner_html, "<script"
      assert_same strict_policy, result.scrub_policy
    end

    it "does not let two parsed objects share a policy accidentally" do
      strict_doc = Loofah.html5_document(POLICY_HTML, policy: strict_policy)
      default_doc = Loofah.html5_document(POLICY_HTML)

      refute_same strict_doc.scrub_policy, default_doc.scrub_policy
      assert_same Loofah::HTML5::Policy.default, default_doc.scrub_policy
    end

    it "uses the policy for attribute value and CSS rules" do
      policy = Loofah::HTML5::Policy.new(
        allowed_elements: ["p", "a"],
        allowed_attributes: ["href", "style"],
        allowed_protocols: ["https"],
        allowed_css_properties: ["color"],
        allowed_css_keywords: ["red"],
      )
      fragment = Loofah.html5_fragment(
        %(<p style="color:red;font-size:12px"><a href="http://example.com/">http</a><a href="https://example.com/">https</a></p>),
        policy: policy,
      )
      fragment.scrub!(:strip)

      assert_equal %(<p style="color:red;"><a>http</a><a href="https://example.com/">https</a></p>), fragment.to_s
    end

    it "applies the same policy to every scrubber in a chain" do
      doc = Loofah.html5_document(POLICY_HTML, policy: strict_policy)
      doc.scrub!(:strip).scrub!(:nofollow)

      body = doc.xpath("/html/body").inner_html
      assert_includes body, %(<a href="http://example.com/" rel="nofollow">)
      refute_includes body, "target="
      refute_includes body, "<img"
      refute_includes body, "<script"
    end

    it "uses the fragment's policy even when it was rebound after parsing" do
      fragment = Loofah.html5_fragment("<p style='color:red'>x</p>")
      fragment.scrub_policy = Loofah::HTML5::Policy.new(allowed_elements: ["p"], allowed_attributes: [])
      fragment.scrub!(:strip)

      assert_equal "<p>x</p>", fragment.to_s
    end

    it "keeps the policy scoped to each scrub without sharing scrubber state" do
      scrubber = Loofah::Scrubbers::Strip.new
      strict_fragment = Loofah.html5_fragment("<p style='color:red'>x</p>", policy: strict_policy)
      strict_fragment.scrub!(scrubber)
      default_fragment = Loofah.html5_fragment("<p style='color:red'>x</p>")
      default_fragment.scrub!(scrubber)

      assert_equal "<p>x</p>", strict_fragment.to_s
      assert_equal "<p style=\"color:red;\">x</p>", default_fragment.to_s
      assert_nil Loofah::ScrubBehavior.current_policy
    end

    it "scrubs concurrently with different policies" do
      scrubber = Loofah::Scrubbers::Strip.new
      strict = Loofah::HTML5::Policy.new(allowed_elements: ["p"], allowed_attributes: [])
      html = "<p style='color:red'>x</p>"
      results = {}
      threads = {
        strict: Thread.new { Loofah.html5_fragment(html, policy: strict).scrub!(scrubber).to_s },
        default: Thread.new { Loofah.html5_fragment(html).scrub!(scrubber).to_s },
      }
      threads.each { |name, thread| results[name] = thread.value }

      assert_equal "<p>x</p>", results[:strict]
      assert_equal "<p style=\"color:red;\">x</p>", results[:default]
    end

    it "applies the owning document's policy to a node subtree" do
      doc = Loofah.html5_document(POLICY_HTML, policy: strict_policy)
      doc.xpath("//p").scrub!(:strip)

      assert_includes doc.at_css("p").text, "body link"
    end
  end

  context "same HTML as document and fragment" do
    it "keeps different content because the parse context differs" do
      html = "<head><title>title</title><meta name='description' content='d'></head><p>body</p><style>p{color:red}</style>"

      document = Loofah.html5_document(html).scrub!(:strip)
      fragment = Loofah.html5_fragment(html).scrub!(:strip)

      assert_equal "<p>body</p>p{color:red}", document.xpath("/html/body").inner_html
      assert_equal "<title>title</title>", document.xpath("/html/head").inner_html
      assert_nil fragment.at_css("body")
      assert_equal "<title>title</title><p>body</p>p{color:red}", fragment.to_s
      assert_equal "title", fragment.at_css("title").text
      assert_equal "title", document.at_xpath("/html/head/title").text
    end

    it "keeps the default document body stable for regression" do
      document = Loofah.html5_document("<p class='c'>x</p><script>alert(1)</script>").scrub!(:strip)

      assert_equal "<p class=\"c\">x</p>alert(1)", document.xpath("/html/body").inner_html
    end

    it "keeps the default fragment stable for regression" do
      fragment = Loofah.html5_fragment("<p class='c'>x</p><script>alert(1)</script>").scrub!(:strip)

      assert_equal "<p class=\"c\">x</p>alert(1)", fragment.to_s
    end
  end
end
