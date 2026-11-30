# frozen_string_literal: true

require "set"

module Loofah
  module HTML5 # :nodoc:
    #
    #  A Policy is the set of rules used by the HTML5 scrubbers. The default policy is built from
    #  SafeList, and a policy can be supplied to the parse methods to bind the rules to that
    #  document or fragment. Every scrubber run on the document or fragment then applies the same
    #  policy, including when several scrubbers are chained.
    #
    #    policy = Loofah::HTML5::Policy.new(
    #      allowed_elements: ["p", "a", "b"],
    #      allowed_attributes: ["href", "title"],
    #    )
    #    doc = Loofah.html5_document(html, policy: policy)
    #    doc.scrub!(:strip)
    #
    #  Unspecified rule sets default to the values in SafeList, so a policy may override only the
    #  parts that differ for a given content context.
    #
    class Policy
      class << self
        # The policy used when none is bound to a parsed document or fragment.
        def default
          @default ||= new
        end

        # Returns +policy+ when it is already a Policy, and the default policy when it is nil.
        # Anything else is rejected so a misspelled or foreign object cannot silently change rules.
        def resolve(policy)
          return policy if policy.is_a?(self)

          return default if policy.nil?

          raise ArgumentError, "expected a #{self} or nil, got #{policy.inspect}"
        end

        # @api private
        def build_set(value)
          set = value.is_a?(Set) ? value.dup : Set.new(value)
          set.merge(set.filter_map { |member| member.downcase if member.respond_to?(:downcase) })
          set.freeze
        end
      end

      attr_reader :allowed_elements, :allowed_attributes, :allowed_css_properties,
        :allowed_css_keywords, :allowed_css_functions, :allowed_svg_properties,
        :allowed_protocols, :allowed_uri_data_mediatypes, :shorthand_css_properties,
        :attr_val_is_uri, :svg_attr_val_allows_ref, :svg_allow_local_href,
        :svg_href_attributes, :structural_elements

      def initialize(
        allowed_elements: SafeList::ALLOWED_ELEMENTS,
        allowed_attributes: SafeList::ALLOWED_ATTRIBUTES,
        allowed_css_properties: SafeList::ALLOWED_CSS_PROPERTIES,
        allowed_css_keywords: SafeList::ALLOWED_CSS_KEYWORDS,
        allowed_css_functions: SafeList::ALLOWED_CSS_FUNCTIONS,
        allowed_svg_properties: SafeList::ALLOWED_SVG_PROPERTIES,
        allowed_protocols: SafeList::ALLOWED_PROTOCOLS,
        allowed_uri_data_mediatypes: SafeList::ALLOWED_URI_DATA_MEDIATYPES,
        shorthand_css_properties: SafeList::SHORTHAND_CSS_PROPERTIES,
        attr_val_is_uri: SafeList::ATTR_VAL_IS_URI,
        svg_attr_val_allows_ref: SafeList::SVG_ATTR_VAL_ALLOWS_REF,
        svg_allow_local_href: SafeList::SVG_ALLOW_LOCAL_HREF,
        svg_href_attributes: SafeList::SVG_HREF_ATTRIBUTES,
        structural_elements: SafeList::TAGS_SAFE_WITH_LIBXML2
      )
        @allowed_elements = self.class.build_set(allowed_elements)
        @allowed_attributes = self.class.build_set(allowed_attributes)
        @allowed_css_properties = self.class.build_set(allowed_css_properties)
        @allowed_css_keywords = self.class.build_set(allowed_css_keywords)
        @allowed_css_functions = self.class.build_set(allowed_css_functions)
        @allowed_svg_properties = self.class.build_set(allowed_svg_properties)
        @allowed_protocols = self.class.build_set(allowed_protocols)
        @allowed_uri_data_mediatypes = self.class.build_set(allowed_uri_data_mediatypes)
        @shorthand_css_properties = self.class.build_set(shorthand_css_properties)
        @attr_val_is_uri = self.class.build_set(attr_val_is_uri)
        @svg_attr_val_allows_ref = self.class.build_set(svg_attr_val_allows_ref)
        @svg_allow_local_href = self.class.build_set(svg_allow_local_href)
        @svg_href_attributes = self.class.build_set(svg_href_attributes)
        @structural_elements = self.class.build_set(structural_elements)

        freeze
      end

      # An element survives a scrub when it is either allowed by the policy or is one of the
      # structural elements (html, head, body) that the parser creates around the content.
      def allowed_element?(name)
        allowed_elements.include?(name) || structural_elements.include?(name)
      end

      def allowed_attribute?(name)
        allowed_attributes.include?(name)
      end

      # Returns a new policy with the given rule sets replaced. Unspecified rule sets are copied
      # from this policy.
      def with(**overrides)
        self.class.new(**to_h.merge(overrides))
      end

      def to_h
        {
          allowed_elements: allowed_elements,
          allowed_attributes: allowed_attributes,
          allowed_css_properties: allowed_css_properties,
          allowed_css_keywords: allowed_css_keywords,
          allowed_css_functions: allowed_css_functions,
          allowed_svg_properties: allowed_svg_properties,
          allowed_protocols: allowed_protocols,
          allowed_uri_data_mediatypes: allowed_uri_data_mediatypes,
          shorthand_css_properties: shorthand_css_properties,
          attr_val_is_uri: attr_val_is_uri,
          svg_attr_val_allows_ref: svg_attr_val_allows_ref,
          svg_allow_local_href: svg_allow_local_href,
          svg_href_attributes: svg_href_attributes,
          structural_elements: structural_elements,
        }
      end
    end
  end
end
