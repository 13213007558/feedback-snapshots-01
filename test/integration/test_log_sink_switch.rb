# frozen_string_literal: true
require 'integration_test_helper'

# Integration tests for per-listener log destination switching
# (Pitchfork::LogSink + the `log_sink` listener option).
#
# A LogReceiver is a minimal TCP log collector.  It can be stalled to
# simulate a slow log receiver: while stalled it stops reading, so
# senders block once the kernel buffers fill up.
class LogSinkSwitchTest < Pitchfork::IntegrationTest
  class LogReceiver
    attr_reader :port

    def initialize
      @server = TCPServer.new("127.0.0.1", 0)
      @port = @server.addr[1]
      @mutex = Mutex.new
      @cv = ConditionVariable.new
      @stall = false
      @connections = []
      @records = []
      @acceptor = Thread.new { accept_loop }
    end

    def accept_loop
      loop do
        sock = @server.accept
        @mutex.synchronize { @connections << sock }
        Thread.new { reader_loop(sock) }
      end
    rescue IOError
    end

    def reader_loop(sock)
      buf = +""
      loop do
        wait_while_stalled
        buf << sock.readpartial(16_384)
        @mutex.synchronize do
          while (line = buf.slice!(/\A[^\n]*\n/))
            @records << line
          end
        end
      end
    rescue EOFError, IOError, SystemCallError
      @mutex.synchronize { @connections.delete(sock) }
      sock.close rescue nil
    end

    def wait_while_stalled
      @mutex.synchronize do
        @cv.wait(@mutex) while @stall
      end
    end

    def stall!
      @mutex.synchronize { @stall = true }
    end

    def resume!
      @mutex.synchronize do
        @stall = false
        @cv.broadcast
      end
    end

    def connection_count
      @mutex.synchronize { @connections.size }
    end

    def records
      @mutex.synchronize { @records.dup }
    end

    def biz_ids
      records.filter_map { |r| r[/biz=(\S+)/, 1] }
    end

    def close
      @server.close rescue nil
      @acceptor.kill
    end
  end

  APP_RU = <<~'RUBY'
    class StreamBody
      def initialize(chunks, delay)
        @chunks = chunks
        @delay = delay
      end

      def each
        @chunks.times do |i|
          sleep @delay
          yield "chunk-#{i}\n"
        end
      end

      def close; end
    end

    app = lambda do |env|
      logger = env["rack.logger"]
      biz = env["PATH_INFO"].split("/").last.to_s

      if env["PATH_INFO"].start_with?("/stream/")
        logger.info("biz=#{biz} state=start")
        env["rack.response_finished"] << lambda do |*_|
          logger.info("biz=#{biz} state=final #{"x" * 4_000_000}")
        end
        [200, { "content-type" => "text/plain" }, StreamBody.new(10, 0.3)]
      else
        logger.info("biz=#{biz} state=done") unless biz.empty?
        [200, { "content-type" => "text/plain" }, ["ok\n"]]
      end
    end

    run app
  RUBY

  def setup
    super
    @receivers = []
    File.write("app.ru", APP_RU)
  end

  def teardown
    @receivers.each(&:close)
    super
  end

  def test_per_listener_log_sinks_switch_independently
    old_rx = LogReceiver.new
    new_rx = LogReceiver.new
    @receivers.push(old_rx, new_rx)

    addr, main_port = unused_port
    _, health_port = unused_port

    pid = spawn_server(app: "app.ru", config: sink_config(
      main_port: main_port, health_port: health_port,
      old_rx: old_rx, workers: 2,
    ))

    assert_healthy("http://#{addr}:#{main_port}")
    assert_healthy("http://#{addr}:#{health_port}")
    wait_until("workers connected to old receiver") { old_rx.connection_count == 4 }

    # each listener logs to its own destination
    assert_equal "ok\n", http_get("http://#{addr}:#{main_port}/r/MAIN-1").body
    assert_equal "ok\n", http_get("http://#{addr}:#{health_port}/r/HEALTH-1").body
    wait_until("records reached old receiver") do
      old_rx.biz_ids.include?("MAIN-1") && old_rx.biz_ids.include?("HEALTH-1")
    end
    assert_empty new_rx.biz_ids

    # switching the main listener must not affect the health listener
    switch("main", new_rx)
    wait_until("main sinks moved to new receiver") { new_rx.connection_count == 2 }
    wait_until("main sinks left old receiver") { old_rx.connection_count == 2 }

    assert_equal "ok\n", http_get("http://#{addr}:#{main_port}/r/MAIN-2").body
    assert_equal "ok\n", http_get("http://#{addr}:#{health_port}/r/HEALTH-2").body
    wait_until("records reached their receivers") do
      new_rx.biz_ids.include?("MAIN-2") && old_rx.biz_ids.include?("HEALTH-2")
    end

    refute_includes old_rx.biz_ids, "MAIN-2"
    refute_includes new_rx.biz_ids, "HEALTH-2"
    assert_empty old_rx.biz_ids & new_rx.biz_ids, "no business id may appear in both destinations"

    assert_clean_shutdown(pid)
  end

  def test_switch_with_slow_receiver_and_in_flight_stream
    old_rx = LogReceiver.new
    new_rx = LogReceiver.new
    @receivers.push(old_rx, new_rx)

    addr, main_port = unused_port
    _, health_port = unused_port

    pid = spawn_server(app: "app.ru", config: sink_config(
      main_port: main_port, health_port: health_port,
      old_rx: old_rx, workers: 3,
    ))

    assert_healthy("http://#{addr}:#{main_port}")
    assert_healthy("http://#{addr}:#{health_port}")
    wait_until("workers connected to old receiver") { old_rx.connection_count == 6 }

    # the health listener is switched first, independently of the main one
    switch("health", new_rx)
    wait_until("health sinks moved") { new_rx.connection_count == 3 }
    wait_until("health sinks left old receiver") { old_rx.connection_count == 3 }

    # baseline: a main request logs to the old destination
    assert_equal "ok\n", http_get("http://#{addr}:#{main_port}/r/MAIN-BEFORE").body
    wait_until("baseline record landed") { old_rx.biz_ids.include?("MAIN-BEFORE") }

    # a long stream starts on the main listener, holding the old destination
    stream = Thread.new { http_get("http://#{addr}:#{main_port}/stream/STREAM-1", timeout: 15) }
    wait_until("stream started") { old_rx.biz_ids.include?("STREAM-1") }

    # the old log receiver stalls (slow receiver incident)
    old_rx.stall!

    # the main listener's destination is switched mid-stream
    switch("main", new_rx)
    wait_until("main sinks moved") { new_rx.connection_count == 6 }

    # the in-flight stream still pins the old destination: exactly one
    # old connection remains while the others drained at swap time
    wait_until("only the in-flight stream holds the old destination") do
      old_rx.connection_count == 1
    end

    # the healthy endpoint serves 200 consecutive requests with zero
    # timeouts while the old receiver is stalled
    200.times do |i|
      res = http_get("http://#{addr}:#{health_port}/r/HEALTH-#{i}", timeout: 5)
      assert_equal "ok\n", res.body
    end

    # new requests on the switched listener get their first byte without
    # waiting for the stalled old receiver, and log to the new destination
    5.times do |i|
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      res = http_get("http://#{addr}:#{main_port}/r/MAIN-AFTER-#{i}", timeout: 5)
      elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
      assert_equal "ok\n", res.body
      assert elapsed < 2, "request #{i} waited #{elapsed}s on the stalled receiver"
    end
    wait_until("new records landed in the new receiver") do
      (0...5).all? { |i| new_rx.biz_ids.include?("MAIN-AFTER-#{i}") }
    end
    assert_empty old_rx.biz_ids.grep(/MAIN-AFTER/)

    # the client of the long stream observed a complete response even
    # though the final log record is still blocked on the old receiver
    stream_res = stream.value
    assert_equal 10, stream_res.body.lines.count { |l| l.start_with?("chunk-") }

    # the old receiver recovers: the stream's final record is delivered
    # exactly once to the old destination, then the old descriptor is
    # released (natural drain back to baseline)
    old_rx.resume!
    wait_until("final record drained") do
      old_rx.records.any? { |r| r.include?("biz=STREAM-1") && r.include?("state=final") }
    end
    wait_until("old descriptor released") { old_rx.connection_count == 0 }

    stream_records = old_rx.records.select { |r| r.include?("biz=STREAM-1") }
    assert_equal 1, stream_records.count { |r| r.include?("state=start") },
      "exactly one start record for the stream"
    assert_equal 1, stream_records.count { |r| r.include?("state=final") },
      "exactly one final record for the stream"

    # no business id may appear in both destinations
    assert_empty old_rx.biz_ids & new_rx.biz_ids
    refute_includes new_rx.biz_ids, "STREAM-1"

    # the monitor kept serving the whole time: no restart, still healthy
    refute_stderr("reexecuting")
    assert_healthy("http://#{addr}:#{main_port}")
    assert_healthy("http://#{addr}:#{health_port}")

    assert_clean_shutdown(pid)
  end

  def test_log_sink_survives_hot_restart
    old_rx = LogReceiver.new
    new_rx = LogReceiver.new
    @receivers.push(old_rx, new_rx)

    addr, main_port = unused_port
    _, health_port = unused_port

    pid = spawn_server(app: "app.ru", config: <<~RUBY)
      restart_command [#{Gem.ruby.inspect}, #{Pitchfork::IntegrationTest::BIN.inspect}]

      main_sink = Pitchfork::LogSink.new(File.open(File::NULL, "a"))
      health_sink = Pitchfork::LogSink.new(File.open(File::NULL, "a"))

      listen "127.0.0.1:#{main_port}", log_sink: main_sink
      listen "127.0.0.1:#{health_port}", log_sink: health_sink

      worker_processes 2
      timeout 30

      after_worker_fork do |server, worker|
        sinks = { "main" => main_sink, "health" => health_sink }
        connected = {}
        connect = lambda do |name, target|
          next if connected[name] == target

          host, port = target.split(":")
          sock = TCPSocket.new(host, Integer(port))
          sock.sync = true
          sinks.fetch(name).swap(sock)
          connected[name] = target
        end

        connect.call("main", "127.0.0.1:#{old_rx.port}")
        connect.call("health", "127.0.0.1:#{old_rx.port}")

        Thread.new do
          loop do
            sleep 0.05
            begin
              File.foreach("switches.txt") do |line|
                name, target = line.strip.split("=", 2)
                connect.call(name, target) if name && target && !target.empty?
              end
            rescue Errno::ENOENT
            end
          end
        end
      end
    RUBY

    assert_healthy("http://#{addr}:#{main_port}")
    wait_until("workers connected") { old_rx.connection_count == 4 }

    # switch both listeners before the restart
    switch("main", new_rx)
    switch("health", new_rx)
    wait_until("sinks moved") { new_rx.connection_count == 4 }

    # hot restart: the monitor re-execs, listeners are inherited and the
    # log_sink mapping is rebuilt from the re-evaluated config
    Process.kill(:USR1, pid)
    assert_stderr("reexecuting", timeout: 5)
    wait_until("sinks reconnected after restart", timeout: 30) do
      new_rx.connection_count == 4 && old_rx.connection_count == 0
    end

    assert_equal "ok\n", http_get("http://#{addr}:#{main_port}/r/MAIN-RESTART").body
    assert_equal "ok\n", http_get("http://#{addr}:#{health_port}/r/HEALTH-RESTART").body
    wait_until("records routed after restart") do
      new_rx.biz_ids.include?("MAIN-RESTART") && new_rx.biz_ids.include?("HEALTH-RESTART")
    end
    assert_empty old_rx.biz_ids

    assert_clean_shutdown(pid)
  end

  private

  def sink_config(main_port:, health_port:, old_rx:, workers:)
    <<~RUBY
      main_sink = Pitchfork::LogSink.new(File.open(File::NULL, "a"))
      health_sink = Pitchfork::LogSink.new(File.open(File::NULL, "a"))

      listen "127.0.0.1:#{main_port}", log_sink: main_sink
      listen "127.0.0.1:#{health_port}", log_sink: health_sink

      worker_processes #{workers}
      timeout 30

      after_worker_fork do |server, worker|
        sinks = { "main" => main_sink, "health" => health_sink }
        connected = {}
        connect = lambda do |name, target|
          next if connected[name] == target

          host, port = target.split(":")
          sock = TCPSocket.new(host, Integer(port))
          sock.sync = true
          sinks.fetch(name).swap(sock)
          connected[name] = target
        end

        connect.call("main", "127.0.0.1:#{old_rx.port}")
        connect.call("health", "127.0.0.1:#{old_rx.port}")

        Thread.new do
          loop do
            sleep 0.05
            begin
              File.foreach("switches.txt") do |line|
                name, target = line.strip.split("=", 2)
                connect.call(name, target) if name && target && !target.empty?
              end
            rescue Errno::ENOENT
            end
          end
        end
      end
    RUBY
  end

  def switch(name, receiver)
    File.open("switches.txt", "a") do |f|
      f.puts("#{name}=127.0.0.1:#{receiver.port}")
    end
  end

  def wait_until(what, timeout: 15)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    until yield
      if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
        flunk("timed out waiting for: #{what}")
      end
      sleep 0.05
    end
  end
end
