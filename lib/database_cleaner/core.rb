require 'database_cleaner/version'
require 'database_cleaner/cleaners'
require 'forwardable'

module DatabaseCleaner
  class << self
    extend Forwardable
    delegate [
      :[],
      :strategy,
      :strategy=,
      :start,
      :clean,
      :clean_with,
      :cleaning,
    ] => :cleaners

    attr_accessor :allow_remote_database_url, :allow_production, :url_allowlist

    # Environment every cleaned connection must report. Adapters expose their
    # connection's environment through Strategy#database_identity.
    def target_environment
      @target_environment || 'test'
    end

    attr_writer :target_environment

    alias :url_whitelist :url_allowlist
    alias :url_whitelist= :url_allowlist=

    def cleaners
      @cleaners ||= Cleaners.new
    end
    attr_writer :cleaners
  end
end
