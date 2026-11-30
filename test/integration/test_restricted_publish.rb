# frozen_string_literal: true

require "helper"

class IntegrationTestRestrictedPublish < Loofah::TestCase
  # A body that combines every required feature:
  #   * RELEASE-COPY repeats three times (duplicate copy)
  #   * nested formatting (<strong><em>) and block layout containers
  #   * unknown containers (<annotation>, <postbox>, <aside>) that must be
  #     unwrapped, and several fictional confidential paragraphs that must be
  #     pruned in full
  BODY = <<~HTML
    <h1>Shared Release Notes</h1>
    <p>RELEASE-COPY the public paragraph appears twice.</p>
    <div class="layout">
      <p>RELEASE-COPY the public paragraph appears twice.</p>
      <annotation data-confidential="PROJECT-SECRET-TOKEN">
        SECRET-ANNOTATION-TEXT <b>nested secret bold</b>
        <span data-confidential="NESTED-SECRET-TOKEN">SECRET-NESTED-SPAN</span>
      </annotation>
      <section data-confidential="SECTION-SECRET-TOKEN"><p>SECRET-SECTION-PARAGRAPH</p></section>
    </div>
    <postbox>
      <p>PUBLIC-WRAPPER-BODY with <strong>nested <em>formatting</em></strong> and &amp; entity &lt;tag&gt; &nbsp;ok</p>
      <aside data-confidential="ASIDE-SECRET-TOKEN">SECRET-ASIDE-TEXT</aside>
    </postbox>
    <div>line one<br>line&nbsp;two</div>
    <p>RELEASE-COPY the public paragraph appears twice.</p>
  HTML

  # The same document with every marked subtree deleted by hand. It keeps the
  # same containers and whitespace so the scrubber's output can be compared
  # against a reference that never carried a marker.
  PUBLIC_ONLY_BODY = <<~HTML
    <h1>Shared Release Notes</h1>
    <p>RELEASE-COPY the public paragraph appears twice.</p>
    <div class="layout">
      <p>RELEASE-COPY the public paragraph appears twice.</p>
    </div>
    <postbox>
      <p>PUBLIC-WRAPPER-BODY with <strong>nested <em>formatting</em></strong> and &amp; entity &lt;tag&gt; &nbsp;ok</p>
    </postbox>
    <div>line one<br>line&nbsp;two</div>
    <p>RELEASE-COPY the public paragraph appears twice.</p>
  HTML

  # Text content of the marker attribute values, which must never appear in the
  # serialized HTML either (the whole element is pruned, attribute included).
  SECRET_TOKENS = %w[
    PROJECT-SECRET-TOKEN
    NESTED-SECRET-TOKEN
    SECTION-SECRET-TOKEN
    ASIDE-SECRET-TOKEN
  ].freeze

  # Visible text inside the confidential subtrees, which must never reach any
  # of the three output views.
  SECRET_TEXTS = %w[
    SECRET-ANNOTATION-TEXT
    SECRET-NESTED-SPAN
    SECRET-SECTION-PARAGRAPH
    SECRET-ASIDE-TEXT
  ].freeze

  # Collapses runs of whitespace so that content equivalence does not depend
  # on indentation left behind when a marked subtree is pruned.
  def squish(string)
    string.gsub(/[[:space:]]+/, " ").strip
  end

  LOOFAH_HTML_DOCUMENT_CLASSES.each do |klass|
    context "#{klass} document" do
      let(:parsed) { klass.parse("<html><head><title>T</title></head><body>#{BODY}</body></html>") }

      def body_html(node)
        node.at_xpath("/html/body").inner_html
      end

      it "prunes every confidential subtree from the DOM" do
        node = parsed.scrub!(:restricted_publish)

        assert_empty node.xpath("//*[@data-confidential]")
        SECRET_TEXTS.each { |secret| refute_includes node.text, secret }
      end

      it "hides confidential text and attribute values from HTML and both text views" do
        node = parsed.scrub!(:restricted_publish)
        views = [body_html(node), node.text, node.to_text]

        (SECRET_TOKENS + SECRET_TEXTS).each do |secret|
          views.each { |view| refute_includes view, secret }
        end
      end

      it "keeps public content, in order, across DOM, HTML and text views" do
        node = parsed.scrub!(:restricted_publish)

        refute_nil node.at_xpath("//h1")
        refute_nil node.at_xpath("//strong/em")
        assert_equal 3, node.xpath("//p[contains(., 'RELEASE-COPY')]").length
        assert_equal 3, body_html(node).scan("RELEASE-COPY").length
        assert_equal 3, node.text.scan("RELEASE-COPY").length
        assert_equal 3, node.to_text.scan("RELEASE-COPY").length

        html = body_html(node)
        assert_operator html.index("Shared Release Notes"), :<, html.index("RELEASE-COPY")
        assert_operator html.index("PUBLIC-WRAPPER-BODY"), :<, html.index("line one")
      end

      it "unwraps ordinary unknown containers without losing moved public content" do
        node = parsed.scrub!(:restricted_publish)

        assert_empty node.xpath("//annotation | //postbox | //aside")
        assert_includes body_html(node), "PUBLIC-WRAPPER-BODY"
        assert_equal 1, body_html(node).scan("PUBLIC-WRAPPER-BODY").length
        assert_includes node.text, "PUBLIC-WRAPPER-BODY"
      end

      it "preserves the existing entity and whitespace text export conventions" do
        node = parsed.scrub!(:restricted_publish)

        assert_includes node.text, "&amp; entity &lt;tag&gt;"
        refute_includes node.text, "<tag>"
        assert_includes node.to_text, "\nline one\nline"
      end

      it "publishes the same node set as a document that never carried a marker" do
        restricted = parsed.scrub!(:restricted_publish)
        reference = klass.parse("<html><head><title>T</title></head><body>#{PUBLIC_ONLY_BODY}</body></html>")
          .scrub!(:restricted_publish)

        assert_equal reference.xpath("/html/body/*").map(&:name),
          restricted.xpath("/html/body/*").map(&:name)
        assert_equal reference.xpath("/html/body//*").map(&:name),
          restricted.xpath("/html/body//*").map(&:name)
        assert_equal squish(reference.text), squish(restricted.text)
        assert_equal squish(reference.to_text), squish(restricted.to_text)
      end

      it "leaks confidential content under the default strip logic" do
        node = parsed.scrub!(:strip)

        assert_equal 4, node.xpath("//*[@data-confidential]").length
        SECRET_TOKENS.each { |token| assert_includes body_html(node), token }
        SECRET_TEXTS.each { |secret| assert_includes node.text, secret }
      end
    end
  end

  LOOFAH_HTML_DOCUMENT_FRAGMENT_CLASSES.each do |klass|
    context "#{klass} fragment" do
      let(:parsed) { klass.parse(BODY) }

      it "prunes every confidential subtree from the DOM" do
        node = parsed.scrub!(:restricted_publish)

        assert_empty node.css("[data-confidential]")
        SECRET_TEXTS.each { |secret| refute_includes node.text, secret }
      end

      it "hides confidential text and attribute values from HTML and both text views" do
        node = parsed.scrub!(:restricted_publish)
        views = [node.to_s, node.text, node.to_text]

        (SECRET_TOKENS + SECRET_TEXTS).each do |secret|
          views.each { |view| refute_includes view, secret }
        end
      end

      it "keeps public content, in order and with stable counts, across all three views" do
        node = parsed.scrub!(:restricted_publish)

        assert_equal 3, node.to_s.scan("RELEASE-COPY").length
        assert_equal 3, node.text.scan("RELEASE-COPY").length
        assert_equal 3, node.to_text.scan("RELEASE-COPY").length
        assert_equal 1, node.to_s.scan("PUBLIC-WRAPPER-BODY").length

        html = node.to_s
        assert_operator html.index("Shared Release Notes"), :<, html.index("RELEASE-COPY")
        assert_operator html.index("PUBLIC-WRAPPER-BODY"), :<, html.index("line one")
      end

      it "unwraps ordinary unknown containers without losing moved public content" do
        node = parsed.scrub!(:restricted_publish)

        assert_empty node.css("annotation, postbox, aside")
        assert_includes node.to_s, "PUBLIC-WRAPPER-BODY"
        assert_includes node.text, "PUBLIC-WRAPPER-BODY"
        assert_includes node.to_text, "PUBLIC-WRAPPER-BODY"
      end

      it "preserves the existing entity and whitespace text export conventions" do
        node = parsed.scrub!(:restricted_publish)

        assert_includes node.text, "&amp; entity &lt;tag&gt;"
        refute_includes node.text, "<tag>"
        assert_includes node.to_text, "\nline one\nline"
      end

      it "publishes the same node set as a fragment that never carried a marker" do
        restricted = parsed.scrub!(:restricted_publish)
        reference = klass.parse(PUBLIC_ONLY_BODY).scrub!(:restricted_publish)

        assert_equal reference.serialize_root.css("*").map(&:name),
          restricted.serialize_root.css("*").map(&:name)
        assert_equal squish(reference.text), squish(restricted.text)
        assert_equal squish(reference.to_text), squish(restricted.to_text)
      end

      it "leaks confidential content under the default strip logic" do
        node = parsed.scrub!(:strip)

        assert_equal 4, node.css("[data-confidential]").length
        SECRET_TOKENS.each { |token| assert_includes node.to_s, token }
        SECRET_TEXTS.each { |secret| assert_includes node.text, secret }
      end
    end
  end

  context "adversarial nesting" do
    LOOFAH_HTML_DOCUMENT_FRAGMENT_CLASSES.each do |klass|
      context klass do
        it "prunes a marker nested inside an unwrappable unknown container" do
          node = klass.parse(%(<wrapper><em data-confidential="X">DEEP-SECRET</em>KEEP-THIS</wrapper>))
            .scrub!(:restricted_publish)

          refute_includes node.to_s, "DEEP-SECRET"
          refute_includes node.to_s, "X"
          assert_includes node.to_s, "KEEP-THIS"
          assert_equal "KEEP-THIS", node.text
        end

        it "prunes an unknown wrapper nested inside a marked element" do
          node = klass.parse(%(<div data-confidential="Y"><wrap>HIDDEN</wrap></div><span>SHOWN</span>))
            .scrub!(:restricted_publish)

          refute_includes node.to_s, "HIDDEN"
          refute_includes node.to_s, "Y"
          assert_equal "<span>SHOWN</span>", node.to_s
        end

        it "unwraps an unknown container around unsafe markup without dropping public text" do
          node = klass.parse(%(<wrap><object>PUBLIC-OBJECT</object>PUBLIC-SURVIVOR</wrap>))
            .scrub!(:restricted_publish)

          refute_includes node.to_s, "<object>"
          refute_includes node.to_s, "</object>"
          assert_includes node.to_s, "PUBLIC-SURVIVOR"
          assert_includes node.text, "PUBLIC-OBJECT"
        end

        it "treats a marker on an allowed element as a full subtree prune" do
          node = klass.parse(%(<p data-confidential="Z">SECRET-PARAGRAPH</p><p>PUBLIC-PARAGRAPH</p>))
            .scrub!(:restricted_publish)

          refute_includes node.to_s, "SECRET-PARAGRAPH"
          refute_includes node.to_s, "Z"
          assert_equal "<p>PUBLIC-PARAGRAPH</p>", node.to_s
        end

        it "returns the scrubbed node and is resolvable through the scrubber map" do
          node = klass.parse("<p>x</p>")
          result = node.scrub!(:restricted_publish)

          assert_same node, result
          assert_equal Loofah::Scrubbers::RestrictedPublish,
            Loofah::Scrubbers::MAP[:restricted_publish]
        end
      end
    end
  end
end
