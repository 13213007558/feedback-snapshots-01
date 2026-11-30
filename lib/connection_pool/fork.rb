class ConnectionPool
  if Process.respond_to?(:fork)
    INSTANCES = ObjectSpace::WeakMap.new
    private_constant :INSTANCES

    def self.after_fork
      INSTANCES.each_value do |pool|
        # Each pool owns its fork strategy: restricted pools rebuild only from
        # their approved factory and drop inherited connections, while pools
        # without a strategy keep the historical auto-reload behavior.
        pool.after_fork
      end
      nil
    end

    module ForkTracker
      def _fork
        pid = super
        if pid == 0
          ConnectionPool.after_fork
        end
        pid
      end
    end
    Process.singleton_class.prepend(ForkTracker)
  else
    # JRuby, et al
    INSTANCES = nil
    private_constant :INSTANCES

    def self.after_fork
      # noop
    end
  end
end
