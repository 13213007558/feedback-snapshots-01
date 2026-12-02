# frozen_string_literal: true

require "nokogiri"

require_relative "sanitize/version"
require_relative "sanitize/config"
require_relative "sanitize/config/default"
require_relative "sanitize/config/restricted"
require_relative "sanitize/config/basic"
require_relative "sanitize/config/relaxed"
require_relative "sanitize/css"
require_relative "sanitize/transformers/clean_cdata"
require_relative "sanitize/transformers/clean_comment"
require_relative "sanitize/transformers/clean_css"
require_relative "sanitize/transformers/clean_doctype"
require_relative "sanitize/transformers/clean_element"

class Sanitize
  attr_reader :config

  # Matches one or more control characters that should be removed from HTML
  # before parsing, as defined by the HTML living standard.
  #
  # -   https://html.spec.whatwg.org/multipage/parsing.html#preprocessing-the-input-stream
  # -   https://infra.spec.whatwg.org/#control
  REGEX_HTML_CONTROL_CHARACTERS = /[\u0001-\u0008\u000b\u000e-\u001f\u007f-\u009f]+/u

  # Matches one or more non-characters that should be removed from HTML before
  # parsing, as defined by the HTML living standard.
  #
  # -   https://html.spec.whatwg.org/multipage/parsing.html#preprocessing-the-input-stream
  # -   https://infra.spec.whatwg.org/#noncharacter
  REGEX_HTML_NON_CHARACTERS = /[\ufdd0-\ufdef\ufffe\uffff\u{1fffe}\u{1ffff}\u{2fffe}\u{2ffff}\u{3fffe}\u{3ffff}\u{4fffe}\u{4ffff}\u{5fffe}\u{5ffff}\u{6fffe}\u{6ffff}\u{7fffe}\u{7ffff}\u{8fffe}\u{8ffff}\u{9fffe}\u{9ffff}\u{afffe}\u{affff}\u{bfffe}\u{bffff}\u{cfffe}\u{cffff}\u{dfffe}\u{dffff}\u{efffe}\u{effff}\u{ffffe}\u{fffff}\u{10fffe}\u{10ffff}]+/u

  # Matches an attribute value that could be treated by a browser as a URL with
  # a protocol prefix, such as "http:" or "javascript:". Any string of zero or
  # more characters followed by a colon is considered a match, even if the colon
  # is encoded as an entity and even if it's an incomplete entity (which IE6 and
  # Opera will still parse).
  REGEX_PROTOCOL = /\A\s*([^\/#]*?)(?::|&#0*58|&#x0*3a)/i

  # Matches one or more characters that should be stripped from HTML before
  # parsing. This is a combination of `REGEX_HTML_CONTROL_CHARACTERS` and
  # `REGEX_HTML_NON_CHARACTERS`.
  #
  # https://html.spec.whatwg.org/multipage/parsing.html#preprocessing-the-input-stream
  REGEX_UNSUITABLE_CHARS = /(?:#{REGEX_HTML_CONTROL_CHARACTERS}|#{REGEX_HTML_NON_CHARACTERS})/u

  #--
  # Class Methods
  #++

  # Returns a sanitized copy of the given full _html_ document, using the
  # settings in _config_ if specified.
  #
  # When sanitizing a document, the `<html>` element must be allowlisted or an
  # error will be raised. If this is undesirable, you should probably use
  # {.fragment} instead.
  #
  # If _purpose_ is given, the named publish purpose's config is used instead
  # of the base config.
  def self.document(html, config = {}, **opts)
    purpose, config = extract_purpose(config, opts)
    Sanitize.new(config).document(html, purpose: purpose)
  end

  # Returns a sanitized copy of the given _html_ fragment, using the settings in
  # _config_ if specified.
  #
  # If _purpose_ is given, the named publish purpose's config is used instead
  # of the base config.
  def self.fragment(html, config = {}, **opts)
    purpose, config = extract_purpose(config, opts)
    Sanitize.new(config).fragment(html, purpose: purpose)
  end

  # Sanitizes the given `Nokogiri::XML::Node` instance and all its children.
  #
  # If _purpose_ is given, the named publish purpose's config is used instead
  # of the base config.
  def self.node!(node, config = {}, **opts)
    purpose, config = extract_purpose(config, opts)
    Sanitize.new(config).node!(node, purpose: purpose)
  end

  # Splits a `:purpose` keyword out of _opts_ and returns the remaining
  # settings merged on top of _config_. This keeps the historical calling
  # convention (config as either a positional Hash or keyword arguments)
  # working while also accepting an optional `:purpose` keyword.
  def self.extract_purpose(config, opts)
    purpose = opts.delete(:purpose)
    config = Config.merge(config, opts) unless opts.empty?
    [purpose, config]
  end
  private_class_method :extract_purpose

  # Aliases for pre-3.0.0 backcompat.
  class << Sanitize
    # @deprecated Use {.document} instead.
    alias_method :clean_document, :document

    # @deprecated Use {.fragment} instead.
    alias_method :clean, :fragment

    # @deprecated Use {.node!} instead.
    alias_method :clean_node!, :node!
  end

  #--
  # Instance Methods
  #++

  # Returns a new Sanitize object initialized with the settings in _config_.
  def initialize(config = {})
    @config = Config.merge(Config::DEFAULT, config)

    # Resolved config, transformer chain, and transformer env are cached per
    # publish purpose so that no purpose ever shares a CSS sanitizer,
    # transformer instance, or mutable env Hash with another purpose (or with
    # a previous run of the same purpose on a different AST).
    @purpose_chains = {}
  end

  # Returns a sanitized copy of the given _html_ document.
  #
  # When sanitizing a document, the `<html>` element must be allowlisted or an
  # error will be raised. If this is undesirable, you should probably use
  # {#fragment} instead.
  #
  # If _purpose_ is given, the named publish purpose's config is used instead
  # of the base config.
  def document(html, purpose: nil)
    return "" unless html

    doc = Nokogiri::HTML5.parse(preprocess(html), **config_for(purpose)[:parser_options])
    node!(doc, purpose: purpose)
    to_html(doc)
  end

  # @deprecated Use {#document} instead.
  alias_method :clean_document, :document

  # Returns a sanitized copy of the given _html_ fragment.
  #
  # If _purpose_ is given, the named publish purpose's config is used instead
  # of the base config.
  def fragment(html, purpose: nil)
    return "" unless html

    frag = Nokogiri::HTML5.fragment(preprocess(html), **config_for(purpose)[:parser_options])
    node!(frag, purpose: purpose)
    to_html(frag)
  end

  # @deprecated Use {#fragment} instead.
  alias_method :clean, :fragment

  # Sanitizes the given `Nokogiri::XML::Node` and all its children, modifying it
  # in place.
  #
  # If _node_ is a `Nokogiri::XML::Document`, the `<html>` element must be
  # allowlisted or an error will be raised.
  #
  # If _purpose_ is given, the named publish purpose's config is used instead
  # of the base config.
  def node!(node, purpose: nil)
    raise ArgumentError unless node.is_a?(Nokogiri::XML::Node)

    config, transformers, transformer_config = chain_for(purpose)

    if node.is_a?(Nokogiri::XML::Document)
      unless config[:elements].include?("html")
        raise Error, 'When sanitizing a document, "<html>" must be allowlisted.'
      end
    end

    node_allowlist = Set.new

    traverse(node) do |n|
      transform_node!(n, node_allowlist, transformers, transformer_config)
    end

    node
  end

  # @deprecated Use {#node!} instead.
  alias_method :clean_node!, :node!

  private

  # Returns the resolved config Hash for the given publish _purpose_. With no
  # purpose, an isolated copy of the base config is returned.
  def config_for(purpose)
    chain_for(purpose).first
  end

  # Returns the resolved config, ordered transformer chain, and reusable env
  # Hash for the given publish _purpose_, building and caching them on first
  # use. Each purpose gets its own isolated instances.
  def chain_for(purpose)
    @purpose_chains[purpose] ||= build_chain(purpose)
  end

  # Builds an isolated config, transformer chain, and env Hash for _purpose_.
  def build_chain(purpose)
    config = Config.for_purpose(@config, purpose)

    transformers = Array(config[:transformers]).dup

    # Default transformers always run at the end of the chain, after any custom
    # transformers.
    transformers << Transformers::CleanElement.new(config)
    transformers << Transformers::CleanComment

    scss = nil

    if config[:elements].include?("style")
      scss = Sanitize::CSS.new(config)
      transformers << Transformers::CSS::CleanElement.new(scss)
    end

    if config[:attributes].values.any? { |attr| attr.include?("style") }
      scss ||= Sanitize::CSS.new(config)
      transformers << Transformers::CSS::CleanAttribute.new(scss)
    end

    transformers << Transformers::CleanDoctype
    transformers << Transformers::CleanCDATA

    transformer_config = {config: config, purpose: purpose}

    [config, transformers, transformer_config]
  end

  # Preprocesses HTML before parsing to remove undesirable Unicode chars.
  def preprocess(html)
    html = html.to_s.dup

    unless html.encoding.name == "UTF-8"
      html.encode!("UTF-8",
        invalid: :replace,
        undef: :replace)
    end

    html.gsub!(REGEX_UNSUITABLE_CHARS, "")
    html
  end

  def to_html(node)
    node.to_html(preserve_newline: true)
  end

  def transform_node!(node, node_allowlist, transformers, transformer_config)
    transformers.each do |transformer|
      # Since transform_node! may be called in a tight loop to process thousands
      # of items, we can optimize both memory and CPU performance by:
      #
      # 1. Reusing the same config hash for each transformer
      # 2. Directly assigning values to hash instead of using merge!. Not only
      # does merge! create a new hash, it is also 2.6x slower:
      # https://github.com/JuanitoFatas/fast-ruby#hashmerge-vs-hashmerge-code
      config = transformer_config
      config[:is_allowlisted] = config[:is_whitelisted] = node_allowlist.include?(node)
      config[:node] = node
      config[:node_name] = node.name.downcase
      config[:node_allowlist] = config[:node_whitelist] = node_allowlist

      result = transformer.call(**config)

      if result.is_a?(Hash)
        result_allowlist = result[:node_allowlist] || result[:node_whitelist]

        if result_allowlist.respond_to?(:each)
          node_allowlist.merge(result_allowlist)
        end
      end
    end

    node
  end

  # Performs top-down traversal of the given node, operating first on the node
  # itself, then traversing each child (if any) in order.
  def traverse(node, &block)
    yield node

    child = node.child

    while child
      prev = child.previous_sibling
      traverse(child, &block)

      child = if child.parent == node
        child.next_sibling
      else
        # The child was unlinked or reparented, so traverse the previous node's
        # next sibling, or the parent's first child if there is no previous
        # node.
        prev ? prev.next_sibling : node.child
      end
    end
  end

  class Error < StandardError; end
end
