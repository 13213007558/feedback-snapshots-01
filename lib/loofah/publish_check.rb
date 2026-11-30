# frozen_string_literal: true

module Loofah
  #
  #  A RuntimeError raised when publish output is not safe to publish.
  #
  #  The rejected +check+ is available on the exception so callers can report which
  #  comparison failed.
  #
  class PublishRejected < RuntimeError
    attr_reader :check

    def initialize(check)
      @check = check
      super(
        "publish output is not approved (stable=#{check.stable?}, policy_clean=#{check.policy_clean?})",
      )
    end
  end

  #
  #  A publish check for a composed output tree.
  #
  #  Edit policies are applied to each source fragment before the server composes them.
  #  That is not enough: composing copies nodes into a new host, and serializing the host
  #  can reparse into a different tree. For example, text inside a raw-text element can
  #  close that element and become live markup when the browser reads the published string
  #  again.
  #
  #  This check is based on the host's actual output string, not on the source fragments:
  #
  #    1. serialize the host's output tree,
  #    2. reparse that string in the host's syntactic context,
  #    3. apply the publishing scrubber to the reparsed tree,
  #    4. approve only if reparsing and scrubbing both leave the output unchanged.
  #
  #  The check is read-only. It does not modify the host, and it does not consume the
  #  source fragments, so they remain available for later edits.
  #
  #  The check runs only through this class (or the +Loofah.publish_check+ shortcut),
  #  after composition. It is not run implicitly by +add_child+, +dup+, +scrub!+, or
  #  serialization.
  #
  #    host = Loofah.html5_fragment('<div id="mail"></div>')
  #    slot = host.at_css("#mail")
  #
  #    first = Loofah.html5_fragment("<h1>Subject</h1>")
  #    second = Loofah.html5_fragment("<p>Body</p>")
  #
  #    [first, second].each do |fragment|
  #      fragment.children.each { |node| slot.add_child(node.dup(1, host.document)) }
  #    end
  #
  #    check = Loofah.publish_check(host)
  #    check.approved? # => true
  #    check.output    # => "<div id=\"mail\"><h1>Subject</h1><p>Body</p></div>"
  #
  class PublishCheck
    # The container whose actual output tree is being checked.
    attr_reader :container

    # The exact string that would be published for the composed host.
    attr_reader :output

    # The string produced by reparsing +output+ in the host's context.
    attr_reader :republished

    # The string produced by applying the publishing policy to the reparsed tree.
    attr_reader :sanitized

    # The scrubber or scrubber name used as the publishing policy.
    attr_reader :scrubber

    #
    #  Check +container+, which may be a Nokogiri document, document fragment, or element.
    #
    #  +scrubber+ is the policy applied to the reparsed output. It accepts a built-in
    #  scrubber name (such as +:prune+) or a Loofah::Scrubber, as +scrub!+ does. Pass
    #  +nil+ to check only that the output survives reparsing, without a policy pass;
    #  XML callers should pass their own scrubber or +nil+ because the built-in HTML
    #  safelists are not XML policies.
    #
    def initialize(container, scrubber: :prune)
      @container = container
      @scrubber = scrubber
      @output = serialize_output(container)
      reparse = reparse_output(container, @output)
      @republished = reparse.to_s
      @sanitized = apply_policy(reparse)
    end

    #
    #  Returns true when the host's output survives a serialization round trip.
    #
    def stable?
      republished == output
    end

    #
    #  Returns true when the host's output survives the publishing policy unchanged.
    #
    def policy_clean?
      sanitized == output
    end

    #
    #  Returns true only when the output is both stable and policy-clean.
    #
    def approved?
      stable? && policy_clean?
    end

    #
    #  Returns +output+ when approved, or raises PublishRejected.
    #
    def publish!
      raise PublishRejected, self unless approved?

      output
    end

    #
    #  Returns a hash that can be logged by the publishing step.
    #
    def to_h
      {
        approved: approved?,
        stable: stable?,
        policy_clean: policy_clean?,
        output: output,
        republished: republished,
        sanitized: sanitized,
      }
    end

    private

    def serialize_output(container)
      container.to_s
    end

    def reparse_output(container, output)
      case container
      when Nokogiri::XML::Document
        container.class.parse(output)
      when Nokogiri::XML::DocumentFragment
        container.class.parse(output)
      else
        reparse_element(container, output)
      end
    end

    def reparse_element(container, output)
      fragment_class = container.document.related_class("DocumentFragment")
      context = container.parent
      context = nil if context.is_a?(Nokogiri::XML::Document)

      if context
        fragment_class.new(container.document, output, context: context)
      else
        fragment_class.parse(output)
      end
    end

    def apply_policy(reparse)
      return reparse.to_s if scrubber.nil?

      reparse.scrub!(scrubber).to_s
    end
  end
end
