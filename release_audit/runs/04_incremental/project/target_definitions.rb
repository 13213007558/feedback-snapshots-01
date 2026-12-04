# frozen_string_literal: true

# Release audit fixture - file 2 of 2 (targets + canonical definition).
#
# This file declares the reference target {ReleaseAudit::ChargeTarget#call}
# together with ChargeRequest and ChargeReceipt, and reopens
# ReleaseAudit::InvoiceClient to supply the canonical
# {ReleaseAudit::InvoiceClient#charge} definition with its completed docs.
module ReleaseAudit
  # Target pipeline referenced by the extension registration.
  class ChargeTarget
    # Runs the charge pipeline for a prepared request.
    # @param [ChargeRequest] request prepared charge payload
    # @return [ChargeReceipt] settlement receipt
    def call(request)
      request
    end
  end

  # Payload accepted by the charge pipeline.
  class ChargeRequest; end

  # Receipt returned by the charge pipeline.
  class ChargeReceipt; end

  # Core invoice client, reopening the class first registered in
  # extension_registration.rb.
  class InvoiceClient
    # Charges an invoice through the target pipeline with release-audit wording.
    #
    # Canonical definition that completes the slot registered by the
    # extension file's @!method registration directive. This comment is the
    # final displayed description; the tags below are the completed set.
    #
    # @param [ChargeRequest] request the charge payload
    # @return [ChargeReceipt] receipt carrying the settlement id
    # @see ChargeTarget#call
    def charge(request)
      ChargeTarget.new.call(request)
    end
  end
end
