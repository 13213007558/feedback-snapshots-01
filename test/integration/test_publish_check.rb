# frozen_string_literal: true

require "helper"

class IntegrationTestPublishCheck < Loofah::TestCase
  LOOFAH_HTML_VERSIONS.each do |version|
    context "#{version} publish check" do
      let(:html_version) { version }

      def fragment(html)
        Loofah.send("#{html_version}_fragment", html)
      end

      def document(html)
        Loofah.send("#{html_version}_document", html)
      end

      def crafted_piece
        piece = fragment("<p>legit</p>")
        style = piece.document.create_element("style")
        style.add_child(piece.document.create_text_node("</style><img src=x onerror=alert(1)>"))
        piece.add_child(style)
        piece
      end

      def compose(host, parts)
        slot = host.at_css("#mail")
        parts.each do |part|
          part.children.each { |node| slot.add_child(node.dup(1, host.document)) }
        end
        slot
      end

      it "approves two ordinary fragments merged into an ordinary host" do
        first = fragment("<h1>Subject</h1><p>Hello &amp; welcome</p>")
        second = fragment("<ul><li>one</li><li>two</li></ul>")

        host = fragment('<div id="mail"></div>')
        slot = compose(host, [first, second])
        check = Loofah.publish_check(slot)

        assert_equal true, check.approved?
        assert_equal true, check.stable?
        assert_equal true, check.policy_clean?
        assert_equal slot.to_s, check.output
        assert_match(/Hello &amp; welcome/, check.output)
      end

      it "keeps the source fragments available for later edits" do
        first = fragment("<h1>Subject</h1><p>Hello &amp; welcome</p>")
        second = fragment("<ul><li>one</li><li>two</li></ul>")

        host = fragment('<div id="mail"></div>')
        compose(host, [first, second])
        Loofah.publish_check(host)

        assert_includes first.to_s, "<h1>Subject</h1>"
        assert_includes first.to_s, "Hello &amp; welcome"
        assert_includes second.to_s, "<li>one</li>"
        assert_includes second.to_s, "<li>two</li>"

        second.children.first.add_child(fragment("<li>three</li>").children.first.dup(1, second.document))
        assert_includes second.to_s, "<li>three</li>"
      end

      it "reflects the merge order in the output it checks" do
        first = fragment("<p>alpha</p>")
        second = fragment("<p>beta</p>")

        forward = Loofah.publish_check(compose(fragment('<div id="mail"></div>'), [first, second]))
        reverse = Loofah.publish_check(compose(fragment('<div id="mail"></div>'), [second, first]))

        assert_equal true, forward.approved?
        assert_equal true, reverse.approved?
        assert_operator forward.output.index("alpha"), :<, forward.output.index("beta")
        assert_operator reverse.output.index("beta"), :<, reverse.output.index("alpha")
      end

      it "rejects output that only becomes unsafe when the merged tree is republished" do
        inspected = crafted_piece
        assert_equal "<p>legit</p>", inspected.scrub!(:prune).to_s

        merged = crafted_piece
        host = fragment('<div id="mail"></div>')
        slot = compose(host, [merged])
        check = Loofah.publish_check(slot)

        assert_equal false, check.approved?
        assert_equal false, check.stable?
        assert_equal false, check.policy_clean?
        assert_match(/<img src=x onerror=alert\(1\)>/, check.output)
      end

      it "raises PublishRejected with the failing check" do
        check = Loofah.publish_check(fragment("<p>ok</p><script>alert(1)</script>"))
        assert_equal false, check.approved?
        assert_raises(Loofah::PublishRejected) { check.publish! }

        error = begin
          check.publish!
        rescue Loofah::PublishRejected => e
          e
        end
        assert_same check, error.check
        assert_equal "<p>ok</p><script>alert(1)</script>", check.output
      end

      it "checks a document host using the document's own output" do
        doc = document('<html><body><div id="mail"></div></body></html>')
        first = fragment("<h1>Subject</h1>")
        second = fragment("<p>Body</p>")
        compose(doc, [first, second])

        check = Loofah.publish_check(doc)
        assert_equal true, check.approved?
        assert_equal doc.to_s, check.output
        assert_includes check.output, "Subject"
        assert_includes check.output, "Body"
      end
    end
  end
end
