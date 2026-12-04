# frozen_string_literal: true

# Local marker-only YARD parser extension: marker-beta.
#
# Twin of marker_alpha for the offline approval-convergence check. It
# recognizes `.mkbeta` files, records an invocation marker and registers one
# audit constant. Registration is deferred to YARD::ParserAudit::DecisionGate.

require_relative "../../../lib/yard/parser_audit"

module YARD
  module ParserAudit
    module Extensions
      # Marker parser for `.mkbeta` audit fixtures.
      class MarkerBeta < MarkerParser
        self.audit_entry = Catalogue.entry(:marker_beta)
      end
    end
  end
end
