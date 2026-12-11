# frozen_string_literal: true

module Faktory
  module Archive
    ##
    # Client middleware that stamps archive correlation context carried in
    # Thread.current[:faktory_archive_context] onto every pushed payload.
    # This lets a catalog worker that derives pages while reading directory
    # entries use the normal Job#set/perform_async path inside
    # Faktory::Archive.with_context.
    class ClientMiddleware
      def call(payload, _pool)
        context = Thread.current[:faktory_archive_context]
        if context
          catalog, page = context
          catalog.stamp(payload) if catalog
          page.stamp(payload) if page
        end
        yield
      end
    end

    ##
    # Worker middleware exposing stamped archive references on the job
    # instance when a job carries archive custom metadata.
    class WorkerMiddleware
      def call(job_instance, payload)
        custom = payload["custom"] || {}
        if custom.key?(CATALOG_CUSTOM_KEY) || custom.key?(PAGE_CUSTOM_KEY)
          set_reference(job_instance, :archive_catalog=, :@archive_catalog,
                        CatalogRef.from_h(custom[CATALOG_CUSTOM_KEY]))
          set_reference(job_instance, :archive_page=, :@archive_page,
                        PageRef.from_h(custom[PAGE_CUSTOM_KEY]))
        end
        yield
      end

      private

      def set_reference(job_instance, writer, ivar, value)
        if job_instance.respond_to?(writer)
          job_instance.public_send(writer, value)
        else
          job_instance.instance_variable_set(ivar, value)
        end
      end
    end
  end
end
