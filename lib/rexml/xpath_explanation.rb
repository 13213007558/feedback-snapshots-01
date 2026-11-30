# frozen_string_literal: false

require "set"

require_relative "xpath_parser"

module REXML
  class XPath
    # The result of XPath.explain.
    #
    # An explanation has two views.  #results is the actual node set, in
    # document order, for the classification service itself: the same node
    # objects and the same order as XPath.match.  #to_h is a sanitized report
    # that a troubleshooter may read: it contains locations only for nodes
    # that are allowed to be disclosed and otherwise only a count of the
    # matches that cannot be disclosed.
    #
    # Nothing in the sanitized view is built from node values, node text,
    # exception messages or debug output.  An error report records the phase
    # that failed and the exception class, but not the query, the variables or
    # the exception message, any of which may contain protected text.
    class Explanation
      # The phases reported for a failed explanation.
      #
      # :setup::    The parser, namespace mapping or variables were rejected.
      # :parse::    The XPath expression could not be parsed.
      # :evaluate:: The parsed expression could not be evaluated.
      # :report::   The evaluation succeeded but the matches could not be
      #             classified for the public report.
      PHASES = [:setup, :parse, :evaluate, :report].freeze

      # The nodes that matched, in document order.  The same node objects are
      # returned, not copies.  Treat this view as service-only: it is not part
      # of the sanitized report.
      attr_reader :results

      # The phase that failed, or +nil+ for a successful explanation.
      attr_reader :phase

      # The class name of the exception that failed the explanation, or +nil+.
      attr_reader :error_class

      # The class name of the cause of a failure, when the failure wraps one,
      # or +nil+.  This is a class name only, never a message.
      attr_reader :error_cause_class

      # The number of matched nodes that may not be publicly located.
      attr_reader :anonymous_count

      def initialize(element: nil, path: nil, namespaces: nil, variables: nil,
                     options: nil, public_namespaces: nil,
                     restricted_namespaces: nil)
        @element = element
        @path = path
        @namespaces = namespaces
        @variables = variables
        @options = options || {}
        if public_namespaces.nil? && restricted_namespaces.nil?
          @namespace_mode = :none
          @namespace_set = Set.new
        elsif public_namespaces.nil?
          @namespace_mode = :deny
          @namespace_set = namespace_set(restricted_namespaces)
        else
          @namespace_mode = :allow
          @namespace_set = namespace_set(public_namespaces)
          unless restricted_namespaces.nil?
            @namespace_set -= namespace_set(restricted_namespaces)
          end
        end
        @results = []
        @public_entries = []
        @anonymous_count = 0
        @value_count = 0
        @phase = nil
        @error_class = nil
        @error_cause_class = nil
      end

      # Evaluates the query and builds the sanitized report.  A caller's debug
      # request is accepted for compatibility with XPath.match options, but it
      # is never turned on for an explanation: the report must not be built
      # from debug output.
      def run
        parser = nil
        begin
          @phase = :setup
          unless @namespaces.nil? || @namespaces.kind_of?(Hash)
            raise TypeError, "The namespaces argument, if supplied, must be a hash object."
          end
          unless @variables.kind_of?(Hash)
            raise TypeError, "The variables argument, if supplied, must be a hash object."
          end
          @options = {} if @options.nil?
          unless @options.kind_of?(Hash)
            raise TypeError, "The options argument, if supplied, must be a hash object."
          end
          # The sanitized report never recurses into the parser's debug
          # output, so a caller cannot turn it on for an explanation.
          @options = @options.merge(:debug => false)
          known_options = [:strict, :debug]
          unknown_options = @options.keys - known_options
          unless unknown_options.empty?
            raise ArgumentError, "unknown keyword: #{unknown_options.collect(&:inspect).join(", ")}"
          end
          namespace_set(@public_namespaces) unless @public_namespaces.nil?
          namespace_set(@restricted_namespaces) unless @restricted_namespaces.nil?
          parser = XPathParser.new(**@options)
          parser.namespaces = @namespaces
          parser.variables = @variables || {}
        rescue StandardError => error
          return fail!(error)
        end

        begin
          @phase = :parse
          path = @path.nil? ? "*" : @path
          parsed = Parsers::XPathParser.new.parse(path)
        rescue StandardError => error
          return fail!(error)
        end

        begin
          @phase = :evaluate
          context = @element
          if context.is_a?(Array)
            Kernel.warn("REXML::XPath.explain, REXML::XPath.match dropped support for nodeset...",
                        uplevel: 1)
            if context.empty?
              succeed!([])
              return self
            end
            context = context.first
          end
          # Evaluate against the given context, exactly like XPath.match, so
          # that a relative path or "." has the same meaning it would have in
          # the ordinary query.
          results = parser.match(parsed, context)
        rescue StandardError => error
          return fail!(error)
        end

        begin
          @phase = :report
          succeed!(results)
        rescue StandardError => error
          return fail!(error)
        end

        self
      end

      # Returns +true+ when the query was evaluated.
      def success?
        @error_class.nil?
      end

      # Returns +true+ when the query could not be evaluated.
      def error?
        !success?
      end

      # Returns the number of node results, including anonymous ones.  A query
      # such as +count(...)+ returns a scalar instead of nodes; those are
      # counted separately by #value_count and never enter the public report.
      def matched_count
        @results.size - @value_count
      end

      # Returns the number of non-node results (strings, numbers, booleans).
      def value_count
        @value_count
      end

      # Returns the public entries: hashes with +:location+, +:node_type+ and,
      # for namespace-aware nodes, +:namespace+.
      def public_entries
        @public_entries.collect(&:dup)
      end
      alias_method :public_matches, :public_entries

      # Returns the sanitized report.  This is the only representation that
      # should be given to a troubleshooter.
      def report
        to_h
      end

      def to_h
        if error?
          report = {
            :status => :error,
            :phase => @phase,
            :error => @error_class,
            :matched => 0,
            :public => [],
            :anonymous => 0,
          }
          report[:cause] = @error_cause_class if @error_cause_class
          report
        else
          report = {
            :status => :ok,
            :matched => matched_count,
            :public => public_entries,
            :anonymous => @anonymous_count,
          }
          report[:values] = @value_count if @value_count > 0
          report
        end
      end
      alias_method :to_hash, :to_h

      # Returns the sanitized report as a string.  Never includes node values,
      # node text, the query, variables or exception messages.
      def to_s
        inspect
      end

      # Returns a short, sanitized report.  It shows status, phase, counts and
      # exception class names only; locations are available explicitly from
      # the report hash, and no protected node, text or query is included.
      def inspect
        report = to_h
        details = ["status=#{report[:status]}"]
        if report[:status] == :error
          details << "phase=#{report[:phase]}"
          details << "error=#{report[:error]}"
          if report.key?(:cause)
            details << "cause=#{report[:cause]}"
          end
        else
          details << "matched=#{report[:matched]}"
          details << "anonymous=#{report[:anonymous]}"
          unless report[:public].empty?
            details << "public=#{report[:public].size}"
          end
          if report[:values]
            details << "values=#{report[:values]}"
          end
        end
        "#<#{self.class.name} #{details.join(" ")}>"
      end

      def pretty_print(q)
        q.pp(to_h)
      end

      # Returns the sanitized report as JSON-ready data: hashes, arrays,
      # strings, symbols, numbers, booleans and +nil+ only.  This is safe to
      # serialize and hand to a troubleshooter.
      def as_json(*)
        stringify(to_h)
      end

      private

      # Accepts a URI, a collection of URIs, or a Hash whose values are the
      # URIs (for example a prefix-to-URI namespace mapping).
      def namespace_set(namespaces)
        case namespaces
        when nil
          Set.new
        when String
          Set[namespaces]
        when Hash
          # Hash keys may be arbitrary objects.  Only take the values.
          Set.new(namespaces.values.select {|value| value.kind_of?(String) })
        else
          values = namespaces.respond_to?(:to_a) ? namespaces.to_a : [namespaces]
          Set.new(values.select {|value| value.kind_of?(String) })
        end
      end

      def stringify(value)
        case value
        when Hash
          value.each_with_object({}) do |(key, item), result|
            result[key] = stringify(item)
          end
        when Array
          value.collect {|item| stringify(item) }
        when Symbol
          value.to_s
        when String, Numeric, TrueClass, FalseClass, NilClass
          value
        else
          # The report is built from symbols, strings and counts.  Anything
          # else is not expected, and is replaced rather than serialized.
          nil
        end
      end

      def fail!(error)
        @error_class = error.class.name || error.class.to_s
        cause = error.cause
        if cause
          @error_cause_class = cause.class.name || cause.class.to_s
        end
        @phase = :evaluate unless PHASES.include?(@phase)
        @results = []
        @public_entries = []
        @anonymous_count = 0
        @value_count = 0
        self
      end

      def succeed!(results)
        @results = results
        @phase = nil
        @error_class = nil
        @public_entries = []
        @anonymous_count = 0
        @value_count = 0

        @results.each do |node|
          if node.is_a?(Node)
            entry = public_entry(node)
            if entry
              @public_entries << entry
            else
              @anonymous_count += 1
            end
          else
            # A scalar from a function such as count() has no location.
            @value_count += 1
          end
        end
      end

      # Returns a public entry for +node+, or +nil+ when the node cannot be
      # located publicly.  This includes a public node below a protected
      # ancestor: its location would name that ancestor, so the whole match
      # stays anonymous.
      def public_entry(node)
        return nil unless public_node?(node)
        location = location_for(node)
        return nil if location.nil?
        entry = {
          :location => location,
          :node_type => node.node_type,
        }
        namespace = if node.node_type == :attribute
                      attribute_namespace_for_report(node)
                    else
                      namespace_of(node)
                    end
        # A namespace URI is itself document data.  Only disclose the ones
        # the caller has approved, so a report field cannot become a side
        # channel for a protected namespace name.
        if @namespace_mode == :none
          entry[:namespace] = namespace unless namespace.nil?
        elsif namespace && !namespace.empty? && namespace_approved?(namespace)
          entry[:namespace] = namespace
        end
        entry
      rescue StandardError
        nil
      end

      # The classification follows the matched node's own resolved namespace.
      # It deliberately does not look at the prefix in the query or at the
      # caller's namespace mapping, both of which may point somewhere else
      # after a subtree rebinds the same prefix.
      #
      # A public match inside a protected element is still not publicly
      # locatable, because its path would name the protected ancestor.  Such a
      # match is counted as anonymous rather than given a redacted path, so
      # the report does not disclose even the shape of a protected subtree.
      def public_node?(node)
        return true if @namespace_mode == :none
        # The document node has no namespace, and its location is just "/".
        return true if node.node_type == :document

        return false unless namespace_approved?(namespace_of(node))

        # The location names every ancestor element, so all of them must be
        # approved too.  A protected ancestor makes the match anonymous.
        parent = node_parent(node)
        while parent
          break if parent.node_type == :document
          return false unless namespace_approved?(namespace_of(parent))
          parent = node_parent(parent)
        end
        true
      rescue StandardError
        false
      end

      def namespace_approved?(namespace)
        # A node whose namespace cannot be resolved is never disclosed.
        return false if namespace.nil?
        # An empty namespace URI is not one of the protected namespaces.  The
        # root element and other unqualified elements therefore do not block
        # the location of a public match below them.
        return true if namespace.empty?

        case @namespace_mode
        when :allow
          @namespace_set.include?(namespace)
        when :deny
          !@namespace_set.include?(namespace)
        else
          true
        end
      end

      # The namespace that decides whether the node may be disclosed.  An
      # element or attribute uses its own resolved namespace.  Other node
      # types inherit the containing element's namespace because they have no
      # namespace of their own.
      def namespace_of(node)
        case node.node_type
        when :element
          node.namespace
        when :attribute
          if node.prefix.nil? || node.prefix.empty? ||
             node.prefix == "xmlns"
            # An unprefixed attribute has no namespace of its own.  For
            # disclosure it follows the element that carries it, which is
            # what decides whether its value may be seen.
            element = node.element
            element ? element.namespace : nil
          else
            node.namespace
          end
        when :text, :comment, :processing_instruction
          parent = node_parent(node)
          parent ? parent.namespace : nil
        else
          nil
        end
      rescue StandardError
        nil
      end

      # For the report, an attribute keeps its own namespace when it has a
      # prefix.  An unprefixed attribute has none in XML, so it is reported
      # with the carrying element's namespace, which is what decides whether
      # its value may be seen.
      def attribute_namespace_for_report(node)
        prefix = node.prefix
        if prefix.nil? || prefix.empty?
          element = node.element
          element ? element.namespace : nil
        else
          node.namespace
        end
      rescue StandardError
        nil
      end

      def node_parent(node)
        case node.node_type
        when :attribute
          node.element
        else
          node.parent
        end
      rescue StandardError
        nil
      end

      # Builds a location from structure only: names, node types and sibling
      # indexes.  It never reads text, attribute values or namespace URIs from
      # a node outside the approved set, and it never uses Node#inspect or
      # Node#to_s.
      def location_for(node)
        case node.node_type
        when :document
          "/"
        when :attribute
          parent = node.element
          return nil if parent.nil?
          "#{location_for(parent)}/@#{node.expanded_name}"
        when :text
          element_location(node, "text()")
        when :comment
          element_location(node, "comment()")
        when :processing_instruction
          element_location(node, "processing-instruction()")
        when :element
          element_location(node, nil)
        else
          nil
        end
      rescue StandardError
        nil
      end

      def element_location(node, suffix)
        parent = node_parent(node)
        return nil if parent.nil?
        base = location_for(parent)
        return nil if base.nil?

        # Never build a path through a protected ancestor.  The node should
        # already have been refused, but this keeps the sanitizer safe even if
        # classification and location building drift apart.
        unless parent.node_type == :document || namespace_approved?(namespace_of(parent))
          return nil
        end

        segment = if suffix
                    index = sibling_index(node)
                    index ? "#{suffix}[#{index}]" : suffix
                  else
                    name = node.expanded_name
                    return nil if name.nil?
                    name = name.dup
                    index = sibling_index(node)
                    name << "[#{index}]" if index
                    name
                  end
        if base == "/"
          "#{base}#{segment}"
        else
          "#{base}/#{segment}"
        end
      end

      # Returns the 1-based position among siblings with the same expanded
      # name, or +nil+ when no index is needed.  For text, comment and
      # processing-instruction segments the position is among siblings of the
      # same node type.
      def sibling_index(node)
        parent = node_parent(node)
        return nil if parent.nil?

        siblings = parent.children
        if node.node_type == :element
          same = siblings.select do |sibling|
            sibling.node_type == :element &&
              sibling.expanded_name == node.expanded_name
          end
        else
          same = siblings.select do |sibling|
            sibling.node_type == node.node_type
          end
        end
        return nil if same.size <= 1
        # Use identity: two text nodes or two equal elements compare == even
        # when they are different nodes, and the location must point at this
        # node.
        index = same.each_index.find {|i| same[i].equal?(node) }
        index.nil? ? nil : index + 1
      end
    end
  end
end
