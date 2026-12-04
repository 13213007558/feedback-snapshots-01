# frozen_string_literal: true

module YARD
  module ParserAudit
    # The registered catalogue of the two local, marker-only parser
    # extensions used by the offline security review.
    #
    # Merely listing an entry here never enables it: extension files are not
    # required and parser types are not registered until {DecisionGate}
    # records an approved, per-run decision.
    module Catalogue
      # Repository root derived from this file
      # (`lib/yard/parser_audit/catalogue.rb` -> three levels up).
      ROOT = File.expand_path("../../..", __dir__)

      # @return [Array<Hash>] the immutable catalogue entries
      ENTRIES = [
        {
          id: :marker_alpha,
          label: "marker-alpha",
          class_name: "MarkerAlpha",
          require_file: File.join(ROOT, "examples", "parser_audit", "extensions", "marker_alpha.rb"),
          extension: "mkalpha",
          object_prefix: "MARK_ALPHA",
          primary_fixture: "alpha.mkalpha",
          growth_fixture: "alpha_narrow.mkalpha"
        },
        {
          id: :marker_beta,
          label: "marker-beta",
          class_name: "MarkerBeta",
          require_file: File.join(ROOT, "examples", "parser_audit", "extensions", "marker_beta.rb"),
          extension: "mkbeta",
          object_prefix: "MARK_BETA",
          primary_fixture: "beta.mkbeta"
        }
      ].freeze

      class << self
        # @return [Array<Hash>] all catalogue entries
        def entries
          ENTRIES
        end

        # @return [Array<Symbol>] every registered extension id
        def ids
          ENTRIES.map { |entry| entry[:id] }
        end

        # @param id [Symbol, String] extension id
        # @return [Hash, nil] the catalogue entry, if registered
        def entry(id)
          ENTRIES.find { |entry| entry[:id] == id.to_sym }
        end

        # Resolves the parser class implemented by an entry.
        # @param entry [Hash] catalogue entry
        # @return [Class] the parser class
        def parser_class(entry)
          YARD::ParserAudit::Extensions.const_get(entry[:class_name])
        end

        # @return [String] directory holding the canonical marker fixtures
        def fixtures_dir
          File.join(ROOT, "examples", "parser_audit", "fixtures")
        end

        # @param name [String] fixture file name
        # @return [String] absolute fixture path
        def fixture_path(name)
          File.join(fixtures_dir, name)
        end
      end
    end
  end
end
