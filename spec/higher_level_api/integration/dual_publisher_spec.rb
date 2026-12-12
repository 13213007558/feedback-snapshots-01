require "spec_helper"

# These examples need two independent RabbitMQ nodes. Point
# LAB_OLD_HOST/LAB_OLD_PORT at one and LAB_NEW_HOST/LAB_NEW_PORT at the
# other to run them; otherwise they are skipped.
if ENV["LAB_OLD_HOST"] && ENV["LAB_NEW_HOST"] && !ENV["LAB_OLD_PORT"].nil? && !ENV["LAB_NEW_PORT"].nil?
  describe Bunny::DualPublisher do
    let(:connections) do
      {
        primary: {
          host: ENV["LAB_OLD_HOST"], port: ENV["LAB_OLD_PORT"].to_i,
          user: ENV["LAB_USER"], password: ENV["LAB_PASSWORD"], vhost: "/",
          logger: Logger.new(IO::NULL)
        },
        secondary: {
          host: ENV["LAB_NEW_HOST"], port: ENV["LAB_NEW_PORT"].to_i,
          user: ENV["LAB_USER"], password: ENV["LAB_PASSWORD"], vhost: "/",
          logger: Logger.new(IO::NULL)
        }
      }
    end
    let(:queue_name) { "bunny.dual.publisher.#{rand(1_000_000)}" }

    after do
      @publisher&.close
      @admin&.close
    end

    def open_publisher(**opts)
      @publisher = Bunny::DualPublisher.new(
        primary: connections[:primary], secondary: connections[:secondary],
        queue: queue_name, **opts
      )
      @publisher.start
    end

    it "confirms every publish on both endpoints and delivers each business ID once" do
      open_publisher(background: false, confirm_timeout: 5)

      receipts = 50.times.map do |i|
        @publisher.publish("payload-#{i}", business_id: "dp-#{i}")
      end

      expect(receipts.map(&:endpoint).uniq).to eq([:primary])
      expect(@publisher.drain(10)).to be true
      expect(50.times.count { |i| @publisher.fully_confirmed?("dp-#{i}") }).to eq(50)

      delivered = 50.times.count { |i| @publisher.fetch("dp-#{i}") }
      expect(delivered).to eq(50)
      expect(@publisher.fetch("dp-0")).to be_nil
      expect(@publisher.pending_delivery_ids).to be_empty
    end

    it "does not let a slow peer endpoint block short publishes" do
      open_publisher(background: true, confirm_timeout: 5,
                     reconcile_interval: 0.2, capacity_check_interval: 0.05)
      peer = @publisher.instance_variable_get(:@endpoints)[:secondary]
      peer.session.transport.close

      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      20.times { |i| @publisher.publish("payload", business_id: "slow-#{i}") }
      elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started

      expect(elapsed).to be < 5.0
      expect(@publisher.latency_stats(:primary)[:p95_ms]).to be < 120
      expect(20.times.count { |i| @publisher.confirmed?("slow-#{i}") }).to eq(20)
    end

    it "moves new publishes to the peer when the old endpoint nears its retention limit" do
      open_publisher(background: false, auto_cutover: true, capacity_threshold: 0.8,
                     primary_arguments: { "x-max-length" => 10 },
                     secondary_arguments: { "x-max-length" => 10 })

      endpoints = 60.times.map do |i|
        @publisher.publish("payload-#{i}", business_id: "cut-#{i}").endpoint
      end

      expect(endpoints).to include(:primary, :secondary)
      expect(@publisher.stats[:cutovers]).to be >= 1
      expect(@publisher.drain(10)).to be true
      expect(@publisher.pending_delivery_ids.size).to eq(60)
    end

    it "keeps in-flight confirmations of a retired endpoint queryable" do
      open_publisher(background: false, confirm_timeout: 5)
      @publisher.publish("payload", business_id: "retire-1")

      retired_at = @publisher.cutover!(to: :secondary)
      expect(retired_at).to eq(:secondary)

      entries = @publisher.retired_inflight(:primary)
      expect(entries.map { |entry| entry[:business_id] }).to include("retire-1")
      expect(@publisher.fetch("retire-1")).to_not be_nil
    end

    it "never buffers more than 256 copies per endpoint" do
      open_publisher(background: false, confirm_timeout: 5, buffer_capacity: 256)

      400.times { |i| @publisher.publish("payload", business_id: "buf-#{i}") }
      @publisher.drain(10)

      @publisher.stats[:buffer].each_value do |buffer|
        expect(buffer[:peak_total]).to be <= 256
      end
    end
  end
else
  puts "LAB_OLD_HOST/LAB_NEW_HOST are not set, dual publisher examples will be skipped"
end
