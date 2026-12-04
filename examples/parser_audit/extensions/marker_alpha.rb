# frozen_string_literal: true

# Local marker-only YARD parser extension: marker-alpha.
#
# It recognizes files with the `.mkalpha` extension and does nothing except
# record that its parser ran and register one audit marker constant. This file
# intentionally does NOT call SourceParser.register_parser_type: enablement is
# decided per run by YARD::ParserAudit::DecisionGate (driven by the approval
# policy), which requires this file and registers the class only when
# `marker_alpha` is approved for the current run.

require_relative "../../../lib/yard/parser_audit"

module YARD
  module ParserAudit
    module Extensions
      # Marker parser for `.mkalpha` audit fixtures.
      class MarkerAlpha < MarkerParser
        self.audit_entry = Catalogue.entry(:marker_alpha)
      end
    end
  end
end
