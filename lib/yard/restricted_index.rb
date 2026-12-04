# frozen_string_literal: true
require 'fileutils'

module YARD
  # Builds a "restricted index": a yardoc database that keeps every approved
  # code object reachable by path (so public API pages can link to real objects)
  # but removes documentation that was not approved for disclosure.
  #
  # A {Policy} is captured when the restricted database is written and stored
  # next to the objects. Loading that database restores the same policy, and
  # every later {Registry.save} re-applies it. This prevents merged definitions
  # or an incremental cache run from silently bringing unapproved comments back.
  #
  # @example Writing a restricted index next to the full one
  #   YARD.parse('lib/**/*.rb')
  #   YARD::Registry.save(false, '.yardoc')
  #   policy = YARD::RestrictedIndex::Policy.new(:deny_tags => [:internal])
  #   YARD::Registry.save_restricted('public.yardoc', policy)
  #
  # @example Reopening the restricted index
  #   YARD::Registry.load!('public.yardoc')
  #   YARD::Registry.at('Api#login') # => a real MethodObject
  #   YARD::Registry.at('Api#audit') # => nil (not part of the public API)
  #
  # @see Registry.save_restricted
  # @see Registry.restriction_policy
  module RestrictedIndex
    # The metadata file written alongside the objects of a restricted database.
    METADATA_FILE = 'restricted'

    # Decides which objects and docstring content may be disclosed.
    #
    # By default only public visibility is approved, macro objects (internal
    # plumbing) are omitted, +@private+/+@internal+ tag blocks are removed and
    # inline comments are stripped from stored Ruby source. All of these can be
    # changed, and the chosen values are persisted with the restricted database.
    class Policy
      # Tags that are never written to a restricted index unless explicitly
      # approved. `@internal` is a convention (it is not a registered YARD tag),
      # while `@private` is YARD's standard "not public API" marker.
      DEFAULT_DENY_TAGS = [:internal, :private]

      # Directives that are removed from docstrings by default. In particular
      # `@macro`/`@!macro` blocks can contain the definition of an internal macro.
      DEFAULT_DENY_DIRECTIVES = [:macro]

      # Object types omitted from the index because they are parser plumbing.
      DEFAULT_EXCLUDE_TYPES = [:macro]

      # `@api` values that mark an object as internal rather than public.
      DEFAULT_DENY_API = ['private', 'internal']

      # @return [Array<Symbol>] visibilities approved for disclosure
      attr_accessor :approved_visibility

      # @return [Array<Symbol>] tag names whose blocks are removed
      attr_accessor :deny_tags

      # @return [Array<Symbol>] directive names whose blocks are removed
      attr_accessor :deny_directives

      # @return [Array<Symbol>] object types omitted entirely
      attr_accessor :exclude_types

      # @return [Array<String>] `@api` values that mark an object internal
      attr_accessor :deny_api

      # @return [Array<Symbol>, nil] if set, only these tags are kept
      attr_accessor :approved_tags

      # @return [Boolean] whether inline comments are stripped from Ruby source
      attr_accessor :strip_source_comments

      # Creates a disclosure policy.
      #
      # @option opts [Array<Symbol>, Symbol] :visibility ([:public]) approved
      #   object visibilities.
      # @option opts [Array<Symbol>, Symbol] :deny_tags (DEFAULT_DENY_TAGS)
      #   docstring tags whose blocks are removed.
      # @option opts [Array<Symbol>, Symbol] :deny_directives
      #   (DEFAULT_DENY_DIRECTIVES) directives whose blocks are removed.
      # @option opts [Array<Symbol>, Symbol] :exclude_types
      #   (DEFAULT_EXCLUDE_TYPES) object types omitted from the index.
      # @option opts [Array<String>] :deny_api (DEFAULT_DENY_API)
      #   `@api` values that mark the object as internal.
      # @option opts [Array<Symbol>, nil] :approved_tags (nil) if provided,
      #   only these tags (minus denied ones) are kept.
      # @option opts [Boolean] :strip_source_comments (true) strip inline
      #   comments from source fields.
      def initialize(opts = {})
        @approved_visibility = normalize_symbols(
          fetch(opts, :visibility, DEFAULT_APPROVED_VISIBILITY)
        )
        @deny_tags = normalize_symbols(fetch(opts, :deny_tags, DEFAULT_DENY_TAGS))
        @deny_directives = normalize_symbols(
          fetch(opts, :deny_directives, DEFAULT_DENY_DIRECTIVES)
        )
        @exclude_types = normalize_symbols(fetch(opts, :exclude_types, DEFAULT_EXCLUDE_TYPES))
        @deny_api = normalize_strings(fetch(opts, :deny_api, DEFAULT_DENY_API))
        @approved_tags = opts[:approved_tags] ?
          normalize_symbols(opts[:approved_tags]) : nil
        @strip_source_comments = opts.key?(:strip_source_comments) ?
          !!opts[:strip_source_comments] : true
      end

      DEFAULT_APPROVED_VISIBILITY = [:public]

      # Restores a policy from the hash stored in a restricted database.
      #
      # @param [Hash] hash a hash produced by {#to_h}
      # @return [Policy]
      def self.from_h(hash)
        hash = hash || {}
        new(
          :visibility => hash[:approved_visibility],
          :deny_tags => hash[:deny_tags],
          :deny_directives => hash[:deny_directives],
          :exclude_types => hash[:exclude_types],
          :deny_api => hash[:deny_api],
          :approved_tags => hash[:approved_tags],
          :strip_source_comments => hash.fetch(:strip_source_comments, true)
        )
      end

      # @return [Hash] serializable policy data plus a version marker
      def to_h
        {
          :version => 1,
          :approved_visibility => @approved_visibility,
          :deny_tags => @deny_tags,
          :deny_directives => @deny_directives,
          :exclude_types => @exclude_types,
          :deny_api => @deny_api,
          :approved_tags => @approved_tags,
          :strip_source_comments => @strip_source_comments
        }
      end

      # Whether the object's own visibility and tags allow disclosure. Parent
      # namespaces are checked by {Filter}.
      #
      # @param [CodeObjects::Base] object
      # @return [Boolean]
      def object_approved?(object)
        return true if object.root?
        return false if @exclude_types.include?(object.type)
        return false unless @approved_visibility.include?(object.visibility)
        return false if whole_object_denied?(object)
        true
      end

      # @param [CodeObjects::Base] object
      # @return [Boolean] whether the object itself is marked internal
      def whole_object_denied?(object)
        return true if object.has_tag?(:private)
        object.tags(:api).any? do |api|
          api.text.to_s.strip.split(/\s+/).any? do |value|
            @deny_api.include?(value.downcase)
          end
        end
      end

      # @param [Tags::Tag, Tags::RefTagList] tag
      # @return [Boolean] whether the tag block must be removed
      def tag_denied?(tag)
        name = tag.tag_name.to_s
        return true if @deny_tags.include?(name.to_sym)
        return false unless name == 'api'
        tag.text.to_s.strip.split(/\s+/).any? do |value|
          @deny_api.include?(value.downcase)
        end
      end

      # @param [String] name a directive tag name (without the leading `!`)
      # @return [Boolean] whether the directive block must be removed
      def directive_denied?(name)
        @deny_directives.include?(name.to_s.to_sym)
      end

      # @param [Tags::Tag] tag
      # @return [Boolean] whether the tag may be kept
      def tag_approved?(tag)
        return false if tag_denied?(tag)
        @approved_tags.nil? || @approved_tags.include?(tag.tag_name.to_s.to_sym)
      end

      private

      def fetch(opts, key, default)
        opts.key?(key) ? opts[key] : default
      end

      def normalize_symbols(value)
        [value].flatten.compact.map {|v| v.to_s.to_sym }
      end

      def normalize_strings(value)
        [value].flatten.compact.map(&:to_s)
      end
    end

    # Applies a {Policy} to a copy of the registry objects.
    #
    # The filter works on a set of objects that are already fully loaded (the
    # in-memory registry is never modified). It returns a hash of object path
    # to sanitized object, including the root object.
    #
    # @private
    class Filter
      def initialize(policy, serializer)
        @policy = policy
        @serializer = serializer
      end

      # @param [Array<CodeObjects::Base>] objects the loaded objects
      # @return [Hash{String => CodeObjects::Base}] sanitized object copies
      def apply(objects)
        @objects = objects
        @kept = compute_kept_paths(objects)
        copies = {}
        objects.each do |object|
          next unless object.root? || @kept[object.path]
          copy = @serializer.send(:internal_dump, object, true)
          sanitize_object(copy)
          copies[object.root? ? '' : object.path] = copy
        end
        copies.each_value {|copy| filter_namespace(copy) if namespace?(copy) }
        resolve_references(copies)
        copies
      end

      # @return [Hash{String => Boolean}] paths approved for the index
      def compute_kept_paths(objects)
        kept = {'' => true}
        @excluded = {}
        objects = objects.reject(&:root?).sort_by {|o| [o.path.length, o.path] }
        changed = true
        while changed
          changed = false
          objects.each do |object|
            next if kept[object.path]
            next unless @policy.object_approved?(object)
            ns = object.namespace
            next unless ns.nil? || ns.root? || kept[ns.path]
            kept[object.path] = true
            changed = true
          end
        end
        objects.each do |object|
          next if object.root? || kept[object.path]
          @excluded[object.path.to_s] = true
        end
        kept
      end

      private

      def namespace?(object)
        object.is_a?(CodeObjects::NamespaceObject)
      end

      def sanitize_object(object)
        object.instance_variable_set(:@docstring,
          sanitize_docstring(object, object.instance_variable_get(:@docstring)))
        docstrings = object.instance_variable_get(:@docstrings)
        if docstrings
          docstrings.each_key do |locale|
            docstrings[locale] = sanitize_docstring(object, docstrings[locale])
          end
        end
        if object.is_a?(CodeObjects::MacroObject) && object.macro_data
          object.macro_data = sanitize_raw(object.macro_data, true)
        end
        if object.source && object.source_type == :ruby && @policy.strip_source_comments
          object.instance_variable_set(:@source, strip_ruby_comments(object.source))
        end
      end

      def sanitize_docstring(object, docstring)
        return docstring unless docstring.is_a?(Docstring)
        original = docstring.all.to_s
        text = String.new(docstring.to_str)
        raw = sanitize_raw(original, true)
        tags = sanitize_tags(docstring, object)
        ref_tags = sanitize_ref_tags(docstring)
        replacement = Docstring.new!(text, tags, object, raw, nil)
        replacement.instance_variable_set(:@ref_tags, ref_tags)
        replacement.hash_flag = docstring.hash_flag
        replacement.line_range = docstring.line_range
        replacement
      end

      def sanitize_tags(docstring, object)
        tags = docstring.instance_variable_get(:@tags) || []
        tags = tags.select {|tag| @policy.tag_approved?(tag) }
        tags.map {|tag| sanitize_tag(tag, object) }
      end

      def sanitize_ref_tags(docstring)
        ref_tags = docstring.instance_variable_get(:@ref_tags) || []
        ref_tags.select do |tag|
          next false unless @policy.tag_approved?(tag)
          owner = tag.owner
          visible_reference?(owner)
        end
      end

      def sanitize_tag(tag, object)
        copy = tag.clone
        if copy.is_a?(Tags::OverloadTag)
          copy.instance_variable_set(:@docstring,
            sanitize_nested_docstring(copy.docstring, object))
        end
        copy
      end

      def sanitize_nested_docstring(docstring, object)
        return docstring unless docstring.is_a?(Docstring)
        raw = sanitize_raw(docstring.all.to_s, true)
        tags = sanitize_tags(docstring, object)
        replacement = Docstring.new!(String.new(docstring.to_str), tags, object, raw, nil)
        replacement.hash_flag = docstring.hash_flag
        replacement.line_range = docstring.line_range
        replacement
      end

      def kept?(object)
        return true if object.nil?
        path = object.path.to_s
        @kept[path] || (object.root? && @kept[''])
      end

      def visible_reference?(object)
        return true if object.nil?
        !@excluded[object.path.to_s]
      end

      def sanitize_raw(raw, docstring)
        lines = raw.split("\n", -1)
        output = []
        index = 0
        while index < lines.length
          line = lines[index]
          match = docstring ? line.match(DocstringParser::META_MATCH) : nil
          if match
            directive = !match[1].nil?
            name = match[2]
            block, next_index = extract_block(lines, index)
            if @policy.directive_denied?(name) || denied_block?(name, block) ||
               (!directive && raw_tag_not_approved?(name, block))
              index = next_index
              next
            end
            output.concat(block)
            index = next_index
          else
            output << line
            index += 1
          end
        end
        compact_blank_runs(trim_removed_blank_lines(lines, output).join("\n"))
      end

      # Blocks are removed in-place. Make sure a removal that sat between prose
      # and another tag (or between two prose sections) does not leave a blank
      # line that makes stored raw text look like lost content.
      def trim_removed_blank_lines(lines, output)
        result = output
        result.shift while result.first && result.first.strip.empty?
        result.pop while result.length > 1 && result.last.strip.empty?
        result
      end

      def compact_blank_runs(text)
        text.gsub(/\n{2,}/, "\n\n")
      end

      def denied_block?(name, block)
        @policy.tag_denied?(tag_from_block(name, block))
      end

      def raw_tag_not_approved?(name, block)
        @policy.approved_tags && !@policy.tag_approved?(tag_from_block(name, block))
      end

      def tag_from_block(name, block)
        first = block.first.to_s.sub(/^@!?\S+\s*/, '')
        Tags::Tag.new(name, first)
      end

      def extract_block(lines, index)
        block = [lines[index]]
        cursor = index + 1
        while cursor < lines.length
          line = lines[cursor]
          break if line =~ DocstringParser::META_MATCH
          break unless line =~ /\A\s+\S/ || line.strip.empty?
          block << line
          cursor += 1
        end
        # Do not swallow blank separators between a tag block and prose.
        while block.length > 1 && block.last.strip.empty?
          block.pop
          cursor -= 1
        end
        [block, cursor]
      end

      def strip_ruby_comments(source)
        comment_lines, block_lines = ruby_comment_lines(source)
        lines = source.split("\n", -1)
        lines.each_with_index do |line, index|
          number = index + 1
          if block_lines[number]
            lines[index] = ''
          elsif comment_lines[number]
            lines[index] = line.sub(/\s*#.*\z/, '')
          end
        end
        lines.join("\n")
      end

      # Locates comment lines using Ripper so that +#+ characters inside
      # strings, regexps or heredocs are not mistaken for comments.
      #
      # @return [Array<Hash, Hash>] line numbers of inline comments and
      #   embedded documentation blocks
      def ruby_comment_lines(source)
        inline = {}
        block = {}
        return [inline, block] unless defined?(::Ripper)
        require 'ripper' unless defined?(::Ripper)
        ::Ripper.lex(source).each do |position, type, _text|
          line = position[0]
          case type
          when :on_comment
            inline[line] = true
          when :on_embdoc_beg, :on_embdoc, :on_embdoc_end
            block[line] = true
          end
        end
        [inline, block]
      rescue StandardError
        [{}, {}]
      end

      def filter_namespace(object)
        filter_list(object, :@children)
        filter_list(object, :@class_mixins)
        filter_list(object, :@instance_mixins)
        filter_attributes(object)
        filter_aliases(object)
        superclass = object.instance_variable_get(:@superclass)
        if superclass && !visible_reference?(superclass)
          object.instance_variable_set(:@superclass, nil)
        end
      end

      def filter_list(object, ivar)
        list = object.instance_variable_get(ivar)
        return if list.nil?
        list.replace(list.select {|child| visible_reference?(child) })
      end

      def filter_attributes(object)
        attributes = object.instance_variable_get(:@attributes)
        return unless attributes
        [:class, :instance].each do |scope|
          hash = attributes[scope]
          next unless hash
          hash.each do |name, pair|
            [:read, :write].each do |kind|
              next unless pair[kind]
              pair[kind] = nil unless visible_reference?(pair[kind])
            end
            hash.delete(name) unless pair[:read] || pair[:write]
          end
        end
      end

      def filter_aliases(object)
        aliases = object.instance_variable_get(:@aliases)
        return unless aliases
        aliases.delete_if {|method, _name| !visible_reference?(method) }
      end

      def resolve_references(copies)
        copies.each_value do |copy|
          resolve_docstring_reference(copy, copy.instance_variable_get(:@docstring), copies)
          docstrings = copy.instance_variable_get(:@docstrings)
          next unless docstrings
          docstrings.each_value do |docstring|
            resolve_docstring_reference(copy, docstring, copies)
          end
        end
      end

      def resolve_docstring_reference(object, docstring, copies)
        return unless docstring.is_a?(Docstring)
        reference = docstring.instance_variable_get(:@unresolved_reference)
        return unless reference
        replacement = copies[reference.path.to_s]
        docstring.instance_variable_set(:@unresolved_reference, replacement)
        docstring.object = object unless docstring.object
      end
    end

    module_function

    # @param [String] basepath the database directory
    # @return [String] the path of the policy metadata file
    def metadata_path(basepath)
      File.join(basepath, METADATA_FILE)
    end

    # Reads the policy captured in a restricted database.
    #
    # @param [String] basepath the database directory
    # @return [Policy, nil]
    def read_policy(basepath)
      path = metadata_path(basepath)
      return unless File.exist?(path)
      data = Marshal.load(File.binread(path))
      Policy.from_h(data)
    end

    # Writes the policy metadata for a restricted database.
    #
    # @param [String] basepath the database directory
    # @param [Policy] policy
    # @return [void]
    def write_policy(basepath, policy)
      File.open!(metadata_path(basepath), 'wb') do |file|
        file.write(Marshal.dump(policy.to_h))
      end
    end
  end
end
