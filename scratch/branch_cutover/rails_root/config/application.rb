# frozen_string_literal: true

require "rails"
require "active_record/railtie"
require "active_job/railtie"
require "good_job"

module CutoverRails
  class Application < Rails::Application
    config.load_defaults 8.1
    config.eager_load = false
    config.logger = ActiveSupport::Logger.new($stdout)
    config.log_level = :error
    config.secret_key_base = "cutover-branch-identity-acceptance-secret-key-base-0123456789abcdef"
    config.active_job.queue_adapter = :inline
    config.paths["config/database"] = File.join(__dir__, "database.yml")
  end
end
