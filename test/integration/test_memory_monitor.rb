# frozen_string_literal: true

require 'json'
require 'etc'
require 'integration_test_helper'

# End-to-end coverage for the generation-aware memory monitor
# (Pitchfork::MemoryMonitor + the `memory_alert` configuration).
#
# Linux-only: memory attribution reads /proc/<pid>/smaps_rollup and the
# rollout relies on reforking.  The deterministic accounting/lifecycle
# contract with synthetic rollups is covered in
# test/unit/test_memory_monitor.rb (runs on every platform).
class MemoryMonitorIntegrationTest < Pitchfork::IntegrationTest
  if Pitchfork::REFORKING_AVAILABLE && File.exist?('/proc/self/smaps_rollup')
    STREAM_APP = <<~'RUBY'
      class MemoryStreamBody
        def initialize(id)
          @id = id
        end

        def each
          File.write("stream-start-#{@id}", "#{Process.pid}\n")
          deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 90
          index = 0
          released = lambda do
            File.exist?("release-#{@id}") || File.exist?("release-all")
          end
          until released.call || Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
            yield "chunk-#{@id}-#{index}\n"
            index += 1
            sleep 0.2
          end
          yield "FINAL-DOWNLOAD-#{@id}\n"
          File.write("stream-done-#{@id}", "#{Process.pid}\n")
        end

        def close; end
      end

      app = lambda do |env|
        path = env["PATH_INFO"].to_s
        if path.start_with?("/stream/")
          id = path.split("/").last
          [200, { "content-type" => "text/plain" }, MemoryStreamBody.new(id)]
        elsif path == "/ping"
          [200, { "content-type" => "text/plain" }, ["pong\n"]]
        else
          [404, { "content-type" => "text/plain" }, ["not-found\n"]]
        end
      end

      run app
    RUBY

    def setup
      super
      File.write("app.ru", STREAM_APP)
      @stream_ids = %w[dl1 dl2 dl3]
    end

    def test_memory_monitor_attributes_generations_and_bounds_alerts
      addr, port = unused_port
      status_path = File.expand_path("memory-status.json")
      caliber_path = File.expand_path("memory-caliber.json")

      pid = spawn_server(app: "app.ru", config: <<~CONFIG)
        listen "#{addr}:#{port}"
        worker_processes 5
        timeout 60
        refork_max_unavailable 5

        memory_alert 10_000_000, metric: :shared, scope: :current_generation,
          interval: 0.25, cooldown: 5.0, debounce: 1,
          status_path: "#{status_path}",
          caliber_path: "#{caliber_path}"
      CONFIG

      assert_healthy("http://#{addr}:#{port}")
      wait_for_status("five gen-0 workers reported", timeout: 15) do |data|
        data["reports"].count { |r| r["generation"] == 0 && r["kind"] == "worker" } >= 5
      end

      # Three long downloads occupy slots nr0..nr2.  Start sequentially and
      # wait for each acceptance so placement is deterministic.
      clients = {}
      stream_pids = {}
      @stream_ids.each do |id|
        clients[id] = Thread.new { http_get("http://#{addr}:#{port}/stream/#{id}", timeout: 100) }
        wait_until("stream #{id} started", timeout: 10) do
          marker = "stream-start-#{id}"
          if File.exist?(marker)
            stream_pids[id] = Integer(File.read(marker).strip)
            true
          else
            false
          end
        end
      end
      assert_equal 3, stream_pids.values.uniq.size

      # USR2 reforks from the lowest-numbered current worker (nr0, serving
      # dl1).  Release dl1 so that worker pumps its message queue and spawns
      # the generation-1 mold; dl2/dl3 stay streaming on generation 0.
      Process.kill(:USR2, pid)
      File.write("release-dl1", "")
      wait_until("dl1 completed", timeout: 15) { File.exist?("stream-done-dl1") }
      dl1_response = clients["dl1"].value
      assert_includes dl1_response.body.to_s, "FINAL-DOWNLOAD-dl1"

      wait_for_status("generation [0,1] replacement workers", timeout: 30) do |data|
        data["current_generation"] == [0, 1] &&
          data["reports"].count { |r| r["generation"] == 1 && r["kind"] == "worker" } >= 2
      end
      sleep 1.0

      snapshots = 4.times.map { read_status }.compact
      latest = snapshots.last
      assert latest, "status snapshot expected"
      by_pid = latest["reports"].to_h { |report| [report["pid"], report] }

      %w[dl2 dl3].each do |id|
        stream_pid = stream_pids[id]
        report = by_pid[stream_pid]
        assert report, "long stream pid #{stream_pid} (#{id}) must be reported"
        assert_equal 0, report["generation"], "old download stays on generation 0"
        assert pid_alive?(stream_pid), "old download pid #{stream_pid} alive"

        real = Pitchfork::MemInfo.new(stream_pid)
        pss_tol = [2_000, (report["pss_kb"] * 0.25).to_i].max
        shared_tol = [2_000, (report["shared_kb"] * 0.25).to_i].max
        assert_in_delta real.pss, report["pss_kb"], pss_tol
        assert_in_delta real.shared_memory, report["shared_kb"], shared_tol
      end

      gen1 = latest["reports"].select { |r| r["generation"] == 1 }
      current = latest.dig("totals", "current_generation")
      assert_equal gen1.sum { |r| r["shared_kb"] }, current["shared_kb"],
        "new generation total must only count its own reports"
      assert_equal gen1.sum { |r| r["pss_kb"] }, current["pss_kb"]
      assert_equal latest["reports"].sum { |r| r["shared_kb"] },
                   latest.dig("totals", "all", "shared_kb")
      gen0_pids = latest["reports"].select { |r| r["generation"] == 0 }.map { |r| r["pid"] }
      gen1_pids = gen1.map { |r| r["pid"] }
      assert_empty gen0_pids & gen1_pids

      assert snapshots.none? { |data| !data["alerts"].empty? },
        "correctly attributed readings below the caliber must not alert"
      assert_equal 0, snapshots.map { |data| data["action_count"].to_i }.max.to_i

      # 200 short requests on the new generation's idle replacement workers.
      failures = 0
      max_latency = 0.0
      200.times do |index|
        started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        response = http_get("http://#{addr}:#{port}/ping?n=#{index}", timeout: 5)
        max_latency = [max_latency, Process.clock_gettime(Process::CLOCK_MONOTONIC) - started].max
        failures += 1 unless response.code == "200" && response.body.include?("pong")
      rescue StandardError
        failures += 1
      end
      assert_equal 0, failures, "200 short requests must all succeed"
      assert_operator max_latency, :<, 3.0

      # A genuine breach under the switched caliber fires one bounded action.
      File.write(caliber_path, JSON.generate(metric: "pss", limit_kb: 1))
      wait_for_status("real alert + action", timeout: 12) do |data|
        data["action_count"].to_i >= 1 && !data["alerts"].empty?
      end
      alert = read_status["alerts"].last
      assert_operator alert["value_kb"], :>, 1
      refute_empty alert["sources"]
      %w[dl2 dl3].each { |id| assert pid_alive?(stream_pids[id]), "download #{id} survives alert" }
      assert_equal "200", http_get("http://#{addr}:#{port}/ping", timeout: 5).code

      before = read_status["action_count"].to_i
      sleep 2.0
      assert_equal before, read_status["action_count"].to_i, "cooldown bounds actions"

      File.write(caliber_path, JSON.generate(metric: "shared", limit_kb: 10_000_000))
      File.write("release-all", "")
      %w[dl2 dl3].each do |id|
        response = clients[id].value
        assert_includes response.body.to_s, "FINAL-DOWNLOAD-#{id}"
      end

      wait_until("stream-done markers", timeout: 10) do
        %w[dl2 dl3].all? { |id| File.exist?("stream-done-#{id}") }
      end
      wait_for_status("generation-0 state removed", timeout: 30) do |data|
        data["reports"].none? { |r| r["generation"] == 0 } &&
          %w[dl2 dl3].none? { |id| data["reports"].any? { |r| r["pid"] == stream_pids[id] } }
      end
      %w[dl2 dl3].each do |id|
        wait_until("pid #{stream_pids[id]} exited", timeout: 10) { !pid_alive?(stream_pids[id]) }
      end
      assert read_status["reports"].none? { |r| r["generation"] == 0 }

      # Monitor CPU budget over a quiet window.
      sleep 2.0
      before_ticks = cpu_ticks(pid).sum
      started_at = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      traffic = Thread.new { 60.times { http_get("http://#{addr}:#{port}/ping", timeout: 5) rescue nil } }
      sleep 8.0
      after_ticks = cpu_ticks(pid).sum
      elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started_at
      traffic.join(5)
      clock_ticks = Etc.sysconf(Etc::SC_CLK_TCK) || 100
      cores_used = ((after_ticks - before_ticks) / clock_ticks.to_f) / elapsed
      assert_operator cores_used, :<, 0.05, "monitor CPU #{cores_used.round(4)} cores > 5% budget"

      assert_clean_shutdown(pid)
      refute_match(/monitor loop error|memory monitor error/, read_stderr)
    end

    private

    def read_status
      JSON.parse(File.read("memory-status.json"))
    rescue Errno::ENOENT, JSON::ParserError
      nil
    end

    def wait_for_status(what, timeout: 25, interval: 0.2)
      wait_until(what, timeout: timeout, interval: interval) do
        data = read_status
        data && yield(data)
      end
    end

    def wait_until(what, timeout: 20, interval: 0.1)
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
      until yield
        flunk("timed out waiting for: #{what}") if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
        sleep interval
      end
    end

    def pid_alive?(pid)
      Process.kill(0, pid)
      true
    rescue Errno::ESRCH
      false
    rescue SystemCallError
      true
    end

    def cpu_ticks(pid)
      stat = File.read("/proc/#{pid}/stat")
      fields = stat.rpartition(")").last.split
      [fields[11].to_i, fields[12].to_i]
    end
  end
end
