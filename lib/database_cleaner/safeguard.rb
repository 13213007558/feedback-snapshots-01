require "uri"

module DatabaseCleaner
  class Safeguard
    class Error < Exception
      class RemoteDatabaseUrl < Error
        def initialize
          super("ENV['DATABASE_URL'] is set to a remote URL. Please refer to https://github.com/DatabaseCleaner/database_cleaner#safeguards")
        end
      end

      class ProductionEnv < Error
        def initialize(env)
          super("ENV['#{env}'] is set to production. Please refer to https://github.com/DatabaseCleaner/database_cleaner#safeguards")
        end
      end

      class UrlNotAllowed < Error
        def initialize
          super("ENV['DATABASE_URL'] is set to a URL that is not on the allowlist. Please refer to https://github.com/DatabaseCleaner/database_cleaner#safeguards")
        end
      end

      class WrongEnvironment < Error
        def initialize(identity, identities)
          list = identities.map { |entry| "  - #{entry}" }.join("\n")
          super(
            "Refusing to clean: #{identity} is not in the '#{DatabaseCleaner.target_environment}' environment. " \
            "Every registered connection was inspected before cleaning:\n#{list}\n" \
            "Please refer to https://github.com/DatabaseCleaner/database_cleaner#safeguards"
          )
        end
      end
    end

    class AllowedUrl
      def run
        return if skip?
        raise Error::UrlNotAllowed if database_url_not_allowed?
      end

      private

        def database_url_not_allowed?
          !DatabaseCleaner.url_allowlist.any? {|allowed| allowed === ENV['DATABASE_URL'] }
        end

        def skip?
          !DatabaseCleaner.url_allowlist
        end
    end


    class RemoteDatabaseUrl
      LOCAL = %w(localhost 127.0.0.1)

      def run
        return if skip?
        raise Error::RemoteDatabaseUrl if remote?(ENV['DATABASE_URL'])
      end

      private

        def remote?(url)
          return false unless url
          parsed = URI.parse(url)
          return false if parsed.scheme == 'sqlite' || parsed.scheme == 'sqlite3'

          host = parsed.host
          return false if host.nil? || host.empty?
          return false if LOCAL.include?(host)
          return false if host.end_with? '.local'
          true
        end

        def skip?
          ENV['DATABASE_CLEANER_ALLOW_REMOTE_DATABASE_URL'] ||
            DatabaseCleaner.allow_remote_database_url ||
            DatabaseCleaner.url_allowlist
        end
    end

    class Production
      KEYS = %w(ENV APP_ENV RACK_ENV RAILS_ENV)

      def run
        raise Error::ProductionEnv.new(key) if !skip? && given?
      end

      private

        def given?
          !!key
        end

        def key
          @key ||= KEYS.detect { |key| ENV[key] == 'production' }
        end

        def skip?
          ENV['DATABASE_CLEANER_ALLOW_PRODUCTION'] ||
            DatabaseCleaner.allow_production
        end
    end

    # Collects the identity of every registered connection (explicit and
    # default strategies alike) and refuses to clean if any of them does not
    # point at the target environment. Identity extraction is delegated to the
    # adapter via Strategy#database_identity, so the whole batch is verified
    # before any cleaning begins.
    class DatabaseEnvironment
      def initialize(cleaners = [])
        @cleaners = cleaners
      end

      def run
        identities = collect_identities
        invalid = identities.detect { |identity| identity.environment != DatabaseCleaner.target_environment }
        raise Error::WrongEnvironment.new(invalid, identities) if invalid
      end

      private

        def collect_identities
          @cleaners.filter_map do |cleaner|
            next unless cleaner.respond_to?(:strategy)

            strategy = cleaner.strategy
            strategy.database_identity if strategy.respond_to?(:database_identity)
          end
        end
    end

    CHECKS = [
      RemoteDatabaseUrl,
      Production,
      AllowedUrl,
      DatabaseEnvironment
    ]

    def initialize(cleaners = [])
      @cleaners = cleaners
    end

    def run
      CHECKS.each do |const|
        check = const.instance_method(:initialize).arity == 0 ? const.new : const.new(@cleaners)
        check.run
      end
    end
  end
end
