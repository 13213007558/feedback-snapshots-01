# frozen_string_literal: true

# Release audit fixture - file 1 of 2 (extension / registration side).
#
# The {ReleaseAudit::InvoiceClient#charge} operation is first reserved by
# this extension file through a YARD @!method directive. The real method
# definition, the completed tags and the reference target
# {ReleaseAudit::ChargeTarget#call} are only declared in
# target_definitions.rb (file 2 of the fixture).
module ReleaseAudit
  # Invoice client surface reserved by the extension before the core
  # definition file is loaded.
  class InvoiceClient
    # Extension registration block for the charge operation.
    #
    # This slot is registered here first. The canonical +def+ and the final
    # tag set are supplied later in target_definitions.rb; the references
    # below point at targets that do not exist until file 2 is parsed.
    #
    # @!method charge(request)
    #   Preliminary registration description carried by the extension file.
    #   The lazy link {ReleaseAudit::ChargeTarget#call} and the @see tag
    #   both name the target declared in the second file.
    #   @see ReleaseAudit::ChargeTarget#call
    #   @param [ReleaseAudit::ChargeRequest] request preliminary payload type
    #   @return [ReleaseAudit::ChargeReceipt] preliminary receipt type
  end
end
