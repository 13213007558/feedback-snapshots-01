# frozen_string_literal: true

module Faktory
  module Archive
    ##
    # Mixin for page worker classes. Include it together with Faktory::Job:
    #
    #   class CatalogPageJob
    #     include Faktory::Job
    #     include Faktory::Archive::PageJob
    #
    #     def perform(catalog_hash, page_hash, hint = {})
    #       artifact = produce_page(catalog_page, archive_page)
    #       archive_ledger.record_result!(
    #         archive_catalog.id, archive_page.page_key,
    #         status: "succeeded", artifact: artifact
    #       )
    #     end
    #   end
    #
    # The catalog/page references are read from the job's +custom+ metadata, so
    # a late or redelivered page always reports against the catalog instance
    # that actually accepted it, never against a same-numbered catalog elsewhere.
    module PageJob
      def archive_catalog
        @archive_catalog ||= CatalogRef.from_h(_custom && _custom[CATALOG_CUSTOM_KEY])
      end

      def archive_page
        @archive_page ||= PageRef.from_h(_custom && _custom[PAGE_CUSTOM_KEY])
      end

      # Convenience: record the terminal result through a ledger and return it.
      def complete_archive_page!(ledger, status: "succeeded", artifact: nil, detail: nil)
        raise ArchiveError, "job is not stamped with archive page context" unless archive_page
        ledger.record_result!(
          archive_catalog.id,
          archive_page.page_key,
          status: status,
          artifact: artifact,
          jid: jid,
          detail: detail
        )
      end
    end
  end
end
