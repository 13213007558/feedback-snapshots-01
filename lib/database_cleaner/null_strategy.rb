module DatabaseCleaner
  class NullStrategy
    def start
      # no-op
    end

    def db=(db)
      # no-op
    end

    def clean
      # no-op
    end

    def cleaning(recorder: nil, &block)
      # no-op: there is no lifecycle to record, so the recorder is ignored.
      yield
    end
  end
end
