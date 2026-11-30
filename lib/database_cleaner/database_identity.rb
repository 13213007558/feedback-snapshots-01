module DatabaseCleaner
  # Value object describing the database a strategy is connected to.
  # Adapters build one of these in Strategy#database_identity so the
  # pre-clean safeguard can verify every connection before anything runs.
  class DatabaseIdentity
    attr_reader :orm, :db, :environment, :url

    def initialize(orm:, db:, environment:, url: nil)
      @orm = orm
      @db = db
      @environment = environment
      @url = url
    end

    def to_s
      "#{orm}[#{db}] -> environment=#{environment}" + (url ? " url=#{url}" : "")
    end

    def ==(other)
      other.is_a?(self.class) &&
        orm == other.orm &&
        db == other.db &&
        environment == other.environment &&
        url == other.url
    end
    alias_method :eql?, :==

    def hash
      [orm, db, environment, url].hash
    end
  end
end
