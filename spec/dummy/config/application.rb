require_relative 'boot'

# Pick the frameworks you want:
require "active_record/railtie"
require "action_controller/railtie"
require "action_view/railtie"

Bundler.require(*Rails.groups)

# When the gem itself is not part of the bundle (e.g. the local offline test
# bundle), its lib directory is already on the load path via boot.rb.
require "doorkeeper/openid_connect" unless defined?(Doorkeeper::OpenidConnect)

module Dummy
  class Application < Rails::Application
    # Settings in config/environments/* take precedence over those specified here.
    # Application configuration should go into files in config/initializers
    # -- all .rb files in that directory are automatically loaded.
  end
end
