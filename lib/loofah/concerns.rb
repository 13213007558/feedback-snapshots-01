# frozen_string_literal: true

module Loofah
  #
  #  Mixes +scrub!+ into Document, DocumentFragment, Node and NodeSet.
  #
  #  Traverse the document or fragment, invoking the +scrubber+ on each node.
  #
  #  +scrubber+ must either be one of the symbols representing the built-in scrubbers (see
  #  Scrubbers), or a Scrubber instance.
  #
  #    span2div = Loofah::Scrubber.new do |node|
  #      node.name = "div" if node.name == "span"
  #    end
  #    Loofah.html5_fragment("<span>foo</span><p>bar</p>").scrub!(span2div).to_s
  #    # => "<div>foo</div><p>bar</p>"
  #
  #  or
  #
  #    unsafe_html = "ohai! <div>div is safe</div> <script>but script is not</script>"
  #    Loofah.html5_fragment(unsafe_html).scrub!(:strip).to_s
  #    # => "ohai! <div>div is safe</div> "
  #
  #  Note that this method is called implicitly from the shortcuts Loofah.scrub_html5_fragment et
  #  al.
  #
  #  Please see Scrubber for more information on implementation and traversal, and README.rdoc for
  #  more example usage.
  #
  module ScrubBehavior
    module Node # :nodoc:
      def scrub!(scrubber)
        #
        #  yes. this should be three separate methods. but nokogiri decorates (or not) based on
        #  whether the module name has already been included. and since documents get decorated just
        #  like their constituent nodes, we need to jam all the logic into a single module.
        #
        scrubber = ScrubBehavior.resolve_scrubber(scrubber)
        case self
        when Nokogiri::XML::Document
          scrubber.traverse(root) if root
        when Nokogiri::XML::DocumentFragment
          children.scrub!(scrubber)
        else
          scrubber.traverse(self)
        end
        self
      end

      #
      #  Returns the markup that may be published for +node+, which defaults to this object.
      #
      #  Cleanup may drop nodes from the tree while the caller still holds a reference to them.
      #  Serializing such a reference directly can therefore publish content that cleanup removed.
      #  This method publishes a node only when it is part of this object's current tree.
      #
      #    fragment = Loofah.html5_fragment("<div>safe</div><!-- note --><script>bad()</script>")
      #    note = fragment.xpath(".//comment()").first
      #    fragment.scrub!(:prune)
      #
      #    fragment.export          # => "<div>safe</div>"
      #    note.export              # => ""
      #    fragment.export(note)    # => ""
      #
      #  Passing +node+ is optional: with no argument, the whole current tree is published.
      #
      def export(node = nil)
        ScrubBehavior.export(self, node)
      end

      #
      #  Returns true when +node+ may be published from this object's current tree.
      #
      #    fragment.exportable?(note) # => false once cleanup removed it
      #
      def exportable?(node = self)
        ScrubBehavior.exportable?(self, node)
      end
    end

    module NodeSet # :nodoc:
      def scrub!(scrubber)
        each { |node| node.scrub!(scrubber) }
        self
      end

      def export(node = nil)
        if node
          return "" unless member_root
          return "" unless ScrubBehavior.export_root(node).equal?(member_root)

          ScrubBehavior.export(node, nil)
        else
          map(&:export).join
        end
      end

      def exportable?(node = nil)
        if node
          root = member_root
          !root.nil? && ScrubBehavior.export_root(node).equal?(root)
        else
          any?(&:exportable?)
        end
      end

      private

      # The tree that this set's members belong to, ignoring members that have been removed.
      def member_root
        each do |member|
          root = ScrubBehavior.export_root(member)
          return root if root
        end
        nil
      end
    end

    class << self
      def resolve_scrubber(scrubber) # :nodoc:
        scrubber = Scrubbers::MAP[scrubber].new if Scrubbers::MAP[scrubber]
        unless scrubber.is_a?(Loofah::Scrubber)
          raise Loofah::ScrubberNotFound, "not a Scrubber or a scrubber name: #{scrubber.inspect}"
        end

        scrubber
      end

      # The node bounding what may be published for +node+: the nearest ancestor (including itself)
      # that is a document or fragment. Returns nil for a node that is no longer connected to one.
      def export_root(node) # :nodoc:
        return nil unless node.is_a?(Nokogiri::XML::Node)

        candidate = node
        while candidate
          if candidate.is_a?(Nokogiri::XML::Document) || candidate.is_a?(Nokogiri::XML::DocumentFragment)
            return candidate
          end

          candidate = candidate.parent
        end
        nil
      end

      def exportable?(subject, node) # :nodoc:
        root = export_root(subject)
        !root.nil? && !node.nil? && export_root(node).equal?(root)
      end

      def export(subject, node) # :nodoc:
        root = export_root(subject)
        return "" if root.nil?

        if node
          return "" unless export_root(node).equal?(root)
          return "" if node.is_a?(Nokogiri::XML::Document)

          serialize_export_node(node)
        else
          serialize_export_node(subject)
        end
      end

      def serialize_export_node(node) # :nodoc:
        if node.is_a?(Nokogiri::XML::DocumentFragment)
          node.children.map { |child| serialize_export_node(child) }.join
        else
          node.to_s
        end
      end
    end
  end

  #
  #  Overrides +text+ in Document and DocumentFragment classes, and mixes in +to_text+.
  #
  module TextBehavior
    #
    #  Returns a plain-text version of the markup contained by the document, with HTML entities
    #  encoded.
    #
    #  This method is significantly faster than #to_text, but isn't clever about whitespace around
    #  block elements.
    #
    #    Loofah.html5_document("<h1>Title</h1><div>Content</div>").text
    #    # => "TitleContent"
    #
    #  By default, the returned text will have HTML entities escaped. If you want unescaped
    #  entities, and you understand that the result is unsafe to render in a browser, then you can
    #  pass an argument as shown:
    #
    #    frag = Loofah.html5_fragment("&lt;script&gt;alert('EVIL');&lt;/script&gt;")
    #    # ok for browser:
    #    frag.text                                 # => "&lt;script&gt;alert('EVIL');&lt;/script&gt;"
    #    # decidedly not ok for browser:
    #    frag.text(:encode_special_chars => false) # => "<script>alert('EVIL');</script>"
    #
    def text(options = {})
      result = if serialize_root
        serialize_root.children.reject(&:comment?).map(&:inner_text).join("")
      else
        ""
      end
      if options[:encode_special_chars] == false
        result # possibly dangerous if rendered in a browser
      else
        encode_special_chars(result)
      end
    end

    alias_method :inner_text, :text
    alias_method :to_str, :text

    #
    #  Returns a plain-text version of the markup contained by the fragment, with HTML entities
    #  encoded.
    #
    #  This method is slower than #text, but is clever about whitespace around block elements and
    #  line break elements.
    #
    #    Loofah.html5_document("<h1>Title</h1><div>Content<br>Next line</div>").to_text
    #    # => "\nTitle\n\nContent\nNext line\n"
    #
    def to_text(options = {})
      Loofah.remove_extraneous_whitespace(dup.scrub!(:newline_block_elements).text(options))
    end
  end

  module DocumentDecorator # :nodoc:
    def initialize(*args, &block)
      super
      decorators(Nokogiri::XML::Node) << ScrubBehavior::Node
      decorators(Nokogiri::XML::NodeSet) << ScrubBehavior::NodeSet
    end
  end

  module HtmlDocumentBehavior # :nodoc:
    module ClassMethods
      def parse(*args, &block)
        remove_comments_before_html_element(super)
      end

      private

      # remove comments that exist outside of the HTML element.
      #
      # these comments are allowed by the HTML spec:
      #
      #    https://www.w3.org/TR/html401/struct/global.html#h-7.1
      #
      # but are not scrubbed by Loofah because these nodes don't meet
      # the contract that scrubbers expect of a node (e.g., it can be
      # replaced, sibling and children nodes can be created).
      def remove_comments_before_html_element(doc)
        doc.children.each do |child|
          child.unlink if child.comment?
        end
        doc
      end
    end

    class << self
      def included(base)
        base.extend(ClassMethods)
      end
    end

    def serialize_root
      at_xpath("/html/body")
    end
  end

  module HtmlFragmentBehavior # :nodoc:
    module ClassMethods
      def parse(tags, encoding = nil)
        doc = document_klass.new

        encoding ||= tags.respond_to?(:encoding) ? tags.encoding.name : "UTF-8"
        doc.encoding = encoding

        new(doc, tags)
      end

      def document_klass
        @document_klass ||= if Loofah.html5_support? && self == Loofah::HTML5::DocumentFragment
          Loofah::HTML5::Document
        elsif self == Loofah::HTML4::DocumentFragment
          Loofah::HTML4::Document
        else
          raise ArgumentError, "unexpected class: #{self}"
        end
      end
    end

    class << self
      def included(base)
        base.extend(ClassMethods)
      end
    end

    def to_s
      serialize_root.children.to_s
    end

    alias_method :serialize, :to_s

    def serialize_root
      at_xpath("./body") || self
    end
  end
end
