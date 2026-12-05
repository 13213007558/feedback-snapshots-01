module Delayed
  module JobTypePolicy
    def self.allowed?(job_or_payload, queue = nil)
      permitted = Delayed::Worker.permitted_job_types
      return true if permitted.nil?

      maintenance_queue = Delayed::Worker.maintenance_queue
      return true if maintenance_queue && queue.to_s != maintenance_queue.to_s

      permitted_types = Array(permitted)
      type_name = job_type_name(job_or_payload)
      permitted_types.any? { |type| type_name_for(type) == type_name }
    end

    def self.job_type_name(job_or_payload)
      payload = job_or_payload.respond_to?(:payload_object) ? job_or_payload.payload_object : job_or_payload
      payload.class.name
    end

    def self.type_name_for(type)
      type.respond_to?(:name) ? type.name : type.to_s
    end
  end
end
