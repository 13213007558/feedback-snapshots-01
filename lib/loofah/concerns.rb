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
  #  The rules used by the built-in sanitizing scrubbers come from the policy bound to the parsed
  #  object (see HTML5::Policy), not from a global default. A document and a fragment parsed with
  #  different policies therefore scrub in their own contexts, and every scrubber in a chain
  #  uses the policy of the object it runs on.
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
        policy = ScrubBehavior.policy_for(self)
        case self
        when Nokogiri::XML::Document
          scrubber.traverse(root, policy) if root
        when Nokogiri::XML::DocumentFragment
          # traverse each top-level child so the fragment's own policy, as rebound by the caller,
          # governs the scrub rather than the document it happens to belong to
          children.each { |child| scrubber.traverse(child, policy) }
        else
          scrubber.traverse(self, policy)
        end
        self
      end
    end

    module NodeSet # :nodoc:
      def scrub!(scrubber)
        each { |node| node.scrub!(scrubber) }
        self
      end
    end

    # The rules bound to the parsed object. Documents and fragments created by Loofah carry a
    # policy supplied at parse time; any other node falls back to the document's policy, and then
    # to the default policy.
    def self.policy_for(object) # :nodoc:
      return object.scrub_policy if object.respond_to?(:scrub_policy)

      document = object.respond_to?(:document) ? object.document : nil
      return document.scrub_policy if document.respond_to?(:scrub_policy)

      HTML5::Policy.default
    end

    # Runs the block with +policy+ as the policy in effect for the scrubbers it invokes. The policy
    # stack is per thread, so scrubbers stay free of shared state and can be reused concurrently.
    def self.with_policy(policy) # :nodoc:
      stack = (Thread.current[:loofah_scrub_policies] ||= [])
      stack.push(policy)
      yield
    ensure
      stack.pop
      Thread.current[:loofah_scrub_policies] = nil if stack.empty?
    end

    # The policy in effect for the currently running scrub, if any.
    def self.current_policy # :nodoc:
      stack = Thread.current[:loofah_scrub_policies]
      stack&.last
    end

    class << self
      def resolve_scrubber(scrubber) # :nodoc:
        scrubber = Scrubbers::MAP[scrubber].new if Scrubbers::MAP[scrubber]
        unless scrubber.is_a?(Loofah::Scrubber)
          raise Loofah::ScrubberNotFound, "not a Scrubber or a scrubber name: #{scrubber.inspect}"
        end

        scrubber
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

    # The policy bound to this document at parse time.
    attr_accessor :scrub_policy

    def scrub_policy
      @scrub_policy || HTML5::Policy.default
    end
  end

  module HtmlDocumentBehavior # :nodoc:
    module ClassMethods
      def parse(*args, policy: nil, **kwargs, &block)
        doc = if kwargs.empty?
          super(*args, &block)
        else
          super(*args, **kwargs, &block)
        end
        doc.scrub_policy = HTML5::Policy.resolve(policy)
        remove_comments_before_html_element(doc)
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
      def parse(tags, encoding = nil, policy: nil, **kwargs)
        # HTML5 fragments accept :context, which determines how the markup is parsed. Reuse the
        # context node's document so the fragment and its nodes belong to one document, then bind
        # the policy to it before any node is created.
        context_node = kwargs[:context] || kwargs[:context_]
        doc = if context_node.respond_to?(:document)
          context_node.document
        else
          document_klass.new
        end
        doc.scrub_policy = HTML5::Policy.resolve(policy)

        encoding ||= tags.respond_to?(:encoding) ? tags.encoding.name : "UTF-8"
        doc.encoding = encoding

        fragment = new(doc, tags, **kwargs)
        fragment.scrub_policy = doc.scrub_policy
        fragment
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

    # The policy bound to this fragment at parse time. It defaults to the policy of the document
    # that owns the fragment, so a fragment always scrubs in the context in which it was built.
    attr_accessor :scrub_policy

    def scrub_policy
      @scrub_policy || document.scrub_policy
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
