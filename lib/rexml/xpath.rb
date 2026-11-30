# frozen_string_literal: false
require_relative 'functions'
require_relative 'xpath_parser'
require_relative 'xpath_explanation'

module REXML
  # Wrapper class.  Use this class to access the XPath functions.
  class XPath
    # A base Hash object, supposing to be used when initializing a
    # default empty namespaces set, but is currently unused.
    # TODO: either set the namespaces=EMPTY_HASH, or deprecate this.
    EMPTY_HASH = {}

    # Finds and returns the first node that matches the supplied xpath.
    # element::
    #   The context element
    # path::
    #   The xpath to search for.  If not supplied or nil, returns the first
    #   node matching '*'.
    # namespaces::
    #   If supplied, a Hash which defines a namespace mapping.
    # variables::
    #   If supplied, a Hash which maps $variables in the query
    #   to values. This can be used to avoid XPath injection attacks
    #   or to automatically handle escaping string values.
    #
    #  XPath.first( node )
    #  XPath.first( doc, "//b"} )
    #  XPath.first( node, "a/x:b", { "x"=>"http://doofus" } )
    #  XPath.first( node, '/book/publisher/text()=$publisher', {}, {"publisher"=>"O'Reilly"})
    def XPath::first(element, path=nil, namespaces=nil, variables={}, options={})
      raise "The namespaces argument, if supplied, must be a hash object." unless namespaces.nil? or namespaces.kind_of?(Hash)
      raise "The variables argument, if supplied, must be a hash object." unless variables.kind_of?(Hash)
      match(element, path, namespaces, variables, options).flatten[0]
    end

    # Iterates over nodes that match the given path, calling the supplied
    # block with the match.
    # element::
    #   The context element
    # path::
    #   The xpath to search for.  If not supplied or nil, defaults to '*'
    # namespaces::
    #   If supplied, a Hash which defines a namespace mapping
    # variables::
    #   If supplied, a Hash which maps $variables in the query
    #   to values. This can be used to avoid XPath injection attacks
    #   or to automatically handle escaping string values.
    #
    #  XPath.each( node ) { |el| ... }
    #  XPath.each( node, '/*[@attr='v']' ) { |el| ... }
    #  XPath.each( node, 'ancestor::x' ) { |el| ... }
    #  XPath.each( node, '/book/publisher/text()=$publisher', {}, {"publisher"=>"O'Reilly"}) \
    #    {|el| ... }
    def XPath::each(element, path=nil, namespaces=nil, variables={}, options={}, &block)
      raise "The namespaces argument, if supplied, must be a hash object." unless namespaces.nil? or namespaces.kind_of?(Hash)
      raise "The variables argument, if supplied, must be a hash object." unless variables.kind_of?(Hash)
      match(element, path, namespaces, variables, options).each( &block )
    end

    # Returns an array of nodes matching a given XPath.
    def XPath::match(element, path=nil, namespaces=nil, variables={}, options={})
      parser = XPathParser.new(**options)
      parser.namespaces = namespaces
      parser.variables = variables
      path = "*" unless path
      parser.parse(path,element)
    end

    # Evaluates +path+ like XPath.match and returns an XPath::Explanation.
    #
    # This is the optional, sanitized reporting entry for callers such as a
    # document classification service.  XPath.match keeps returning the
    # ordinary node set; this method additionally classifies each matched
    # node as public or anonymous, and turns failures into a report that
    # names only the failing phase and the exception class.
    #
    # The classification uses the namespace each matched node actually
    # resolved to in the document.  It does not use the prefix written in
    # +path+ or the caller's namespace mapping, because a subtree can rebind
    # the same prefix to another namespace.  A node is anonymized when it or
    # any ancestor element is in a namespace that may not be disclosed,
    # because the location would otherwise name that ancestor.
    #
    # public_namespaces::
    #   The namespace URIs whose nodes and locations may be disclosed.
    # restricted_namespaces::
    #   The namespace URIs that may not be disclosed.  Use this instead of
    #   +public_namespaces+ when most of the document is public.  When both
    #   are given, +public_namespaces+ is reduced by +restricted_namespaces+.
    #   With neither, every match is treated as public.
    #
    # The report has this shape:
    #
    #   {:status => :ok,
    #    :matched => 4,             # node matches
    #    :public => [{:location => "/policy/p:entry[1]",
    #                 :node_type => :element,
    #                 :namespace => "urn:public"}],
    #    :anonymous => 2,           # node matches without a public location
    #    :values => 0}              # scalar results, omitted when zero
    #
    # A failure has +:status => :error+, the +:phase+ (+:setup+, +:parse+,
    # +:evaluate+ or +:report+) and the exception class in +:error+, and
    # optionally the cause class in +:cause+.  It contains no query text,
    # variables, exception message, node text or namespace URI that may not
    # be disclosed.
    #
    # The other arguments are the same as for XPath.match.  A +:debug+ option
    # is accepted but not enabled for an explanation.
    #
    # The ordinary results, with the original node objects and document
    # order, are available from +explanation.results+ for the service itself.
    def XPath::explain(element, path=nil, namespaces=nil, variables={},
                       options={}, public_namespaces: nil,
                       restricted_namespaces: nil)
      Explanation.new(:element => element,
                      :path => path,
                      :namespaces => namespaces,
                      :variables => variables,
                      :options => options,
                      :public_namespaces => public_namespaces,
                      :restricted_namespaces => restricted_namespaces).run
    end
  end
end
