#!/usr/bin/env ruby
# frozen_string_literal: true
#
# End-to-end acceptance for the WEBrick per-route CGI environment
# declaration scenario.
#
# It boots the two-route intranet WEBrick service in-process (real TCP
# listener + real CGI subprocesses), sends the same ordinary request to
# both routes, parses the echo script's report of the environment the
# launched child actually received, reconciles each route against its
# optional declaration, and verifies the original requests remain visible
# in the WEBrick access log.
#
# Run from the repository root:
#
#   sh .feedback/ruby-env.sh ruby examples/cgi_env_convergence/acceptance.rb
#
# or directly (the script adds this repository's lib to $LOAD_PATH):
#
#   ruby examples/cgi_env_convergence/acceptance.rb

require_relative "scenario"
require "net/http"
require "socket"

module CGIEnvConvergence
  module Acceptance
    module_function

    def request_once(port, route, request_id)
      uri = URI("http://127.0.0.1:#{port}#{route[:mount]}?#{QUERY_STRING}")
      Net::HTTP.start(uri.host, uri.port, open_timeout: 5, read_timeout: 20) do |http|
        request = Net::HTTP::Get.new(uri.request_uri)
        request["Host"] = "127.0.0.1:#{port}"
        request["X-Request-Id"] = request_id
        request["X-Role"] = REQUEST_ROLE
        request["Accept"] = "application/json"
        response = http.request(request)
        [response.code.to_i, response.body.to_s]
      end
    end

    # Retries while the in-process server finishes accepting connections.
    def request_route(port, route, request_id, attempts: 30)
      attempts.times do |index|
        return request_once(port, route, request_id)
      rescue Errno::ECONNREFUSED, Errno::EPIPE, SocketError => ex
        sleep(0.1 * (index + 1))
        last_error = ex
      end
      [0, { "error" => last_error.class.name, "message" => last_error.message }.to_json]
    end

    def wait_for_log_lines(log_lines, expected, timeout: 5)
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
      until log_lines.size >= expected ||
            Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
        sleep 0.05
      end
    end

    def run
      puts "=" * 72
      puts "CGI 环境变量路由收敛验收"
      puts "WEBrick #{WEBrick::VERSION} / Ruby #{RUBY_VERSION} / #{RUBY_PLATFORM}"
      puts "回显脚本: #{ECHO_SCRIPT}"
      puts "时间: #{Time.now.iso8601}"
      puts "=" * 72

      log_lines = []
      log_file = File.open(CGIEnvConvergence.access_log_path, "a")
      log_file.sync = true
      server = nil
      server_thread = nil
      port = nil
      transport = :http
      begin
        server = CGIEnvConvergence.build_server(access_log_targets: [log_lines, log_file], port: 0)
        server_thread = server.start
        port = server.listeners[0].addr[1]
      rescue SystemCallError => ex
        transport = :direct
        warn "本地 TCP 监听不可用（#{ex.class}: #{ex.message}），改用离线直驱模式：" \
             "仍经过真实 CGIHandler -> cgi_runner -> 回显脚本子进程边界。"
      end
      if transport == :http
        puts "服务已启动: http://127.0.0.1:#{port}  (访问日志 #{CGIEnvConvergence.access_log_path})"
      else
        puts "离线直驱模式: 不绑定 TCP 端口，直接驱动两条路由的 CGIHandler 与真实子进程"
        puts "访问日志格式仍由 WEBrick::AccessLog 按原请求生成 (#{CGIEnvConvergence.access_log_path})"
      end
      puts

      results = []
      begin
        ROUTES.each do |route|
          request_id = "accept-#{route[:key]}-#{Process.pid}-#{Time.now.to_i}-#{rand(1_000_000)}"
          if transport == :http
            status, body = request_route(port, route, request_id)
          else
            outcome = CGIEnvConvergence.direct_exercise(route, request_id)
            log_lines << outcome[:log_line]
            status, body = outcome[:status], outcome[:body]
          end
          result =
            if status == 200
              CGIEnvConvergence.evaluate_route(route, body, request_id)
            else
              {
                route: route, request_id: request_id, report: nil,
                reconciliation: nil, received_names: [], raw_received_names: [],
                platform_injected: [], expected_names: route[:allow].sort,
                watched: {}, failures: ["HTTP 请求失败 status=#{status} body=#{body[0, 400].inspect}"],
              }
            end
          results << result
          render_route(result)
        end

        if transport == :http
          wait_for_log_lines(log_lines, ROUTES.size)
        end
        log_check = CGIEnvConvergence.check_access_log(log_lines, results)
        render_conflict_matrix(results)
        render_access_log(log_check)

        all_failures = results.flat_map { |result| result[:failures] } + log_check[:failures]
        write_result_artifact(transport, port, results, log_check, all_failures.empty?)
        render_summary(all_failures)
        all_failures.empty?
      ensure
        if server
          begin
            server.shutdown
            server_thread.join(3)
          rescue StandardError => ex
            warn "shutdown error: #{ex.class}: #{ex.message}"
          ensure
            log_file.close
          end
        else
          log_file.close
        end
      end
    end

    def render_route(result)
      route = result[:route]
      puts "-" * 72
      puts "[路由] #{route[:mount]}  用途=#{route[:purpose]}"
      puts "       #{route[:description]}"
      puts "  请求 X-Request-Id: #{result[:request_id]}"
      if result[:report]
        puts "  子进程 pid=#{result[:report]["pid"]}  SCRIPT_NAME=#{result[:report]["route_script_name"].inspect}"
      end

      puts "  路由可选声明批准集合 (#{route[:allow].size} 项):"
      puts "    #{route[:allow].join(", ")}"

      puts "  子进程实际收到的环境集合 (#{result[:raw_received_names].size} 项，为回显脚本所见原始集合):"
      result[:raw_received_names].each { |name| puts "    - #{name}" }
      unless result[:platform_injected].empty?
        puts "  注: #{result[:platform_injected].join(", ")} 由操作系统在进程启动时注入," \
             "不在路由声明/WEBrick 派生边界内，对账时单列。"
      end

      if result[:watched] && !result[:watched].empty?
        puts "  普通变量回显 (名称 = 值):"
        WATCHED_NAMES.each do |name|
          value = result[:watched][name]
          rendered = value.nil? ? "<未收到>" : truncate_value(name, value)
          puts "    #{name.ljust(18)} = #{rendered}"
        end
      end

      if (rec = result[:reconciliation])
        puts "  按实际启动脚本核对: 收敛=#{rec[:converged] ? "是" : "否"}"
        puts "    未批准但实际收到: #{rec[:denied_but_received].inspect}"
        puts "    已批准但缺失:     #{rec[:allowed_but_missing].inspect}"
      end

      if result[:failures].empty?
        puts "  结论: PASS — 子进程只收到该路由声明所准集合"
      else
        puts "  结论: FAIL"
        result[:failures].each { |failure| puts "    ✗ #{failure}" }
      end
      puts
    end

    def render_conflict_matrix(results)
      by_key = results.each_with_object({}) { |result, hash| hash[result[:route][:key]] = result }
      conflict = %w[HOME USER LOGNAME HTTP_X_ROLE]
      puts "-" * 72
      puts "[同一变量、两种批准]  两个路由对同名变量的实际到达情况"
      header = format("  %-16s %-34s %-34s", "变量", "ops (/routes/ops)", "report (/routes/report)")
      puts header
      conflict.each do |name|
        ops = by_key["ops"]
        report = by_key["report"]
        ops_cell = presence_cell(ops, name)
        report_cell = presence_cell(report, name)
        puts format("  %-16s %-34s %-34s", name, ops_cell, report_cell)
      end
      puts
    end

    def presence_cell(result, name)
      return "<无结果>" unless result
      value = result[:watched][name]
      if result[:received_names].include?(name) && !value.nil?
        "已批准·已收到 (#{truncate_value(name, value)})"
      elsif result[:received_names].include?(name)
        "已收到(空值)"
      else
        "未批准·未收到"
      end
    end

    def render_access_log(log_check)
      puts "-" * 72
      puts "[服务日志] 原请求在环境派生/过滤后仍可供 WEBrick AccessLog 使用"
      if log_check[:lines].empty?
        puts "  (没有捕获到访问日志行)"
      else
        log_check[:lines].each { |line| puts "  #{line}" }
      end
      if log_check[:failures].empty?
        puts "  日志核对: PASS — 两条原请求行(含查询串)与请求头均完整记录"
      else
        puts "  日志核对: FAIL"
        log_check[:failures].each { |failure| puts "    ✗ #{failure}" }
      end
      puts
    end

    def render_summary(failures)
      puts "=" * 72
      if failures.empty?
        puts "验收结果: PASS"
        puts "  1. 两个路由各自的子进程实际环境集合与可选声明一致(严格相等)。"
        puts "  2. 同一变量 HOME/USER/LOGNAME/HTTP_X_ROLE 仅 ops 路由获批准并到达,"
        puts "     report 路由的子进程完全未见。"
        puts "  3. 请求派生变量(REQUEST_METHOD/QUERY_STRING/HTTP_X_REQUEST_ID)正确到达。"
        puts "  4. 原请求行与请求头照常写入服务访问日志,环境过滤未触碰 HTTPRequest。"
      else
        puts "验收结果: FAIL (#{failures.size} 项问题)"
        failures.each { |failure| puts "  - #{failure}" }
      end
      puts "=" * 72
    end

    def truncate_value(name, value)
      string = value.to_s
      return string if name != "PATH" || string.size <= 60
      "#{string[0, 57]}..."
    end

    def write_result_artifact(transport, port, results, log_check, success)
      artifact = {
        timestamp: Time.now.iso8601,
        transport: transport,
        webrick_version: WEBrick::VERSION,
        ruby: RUBY_VERSION,
        port: port,
        success: success,
        access_log: CGIEnvConvergence.access_log_path,
        routes: results.map do |result|
          {
            mount: result[:route][:mount],
            purpose: result[:route][:purpose],
            request_id: result[:request_id],
            declared: result[:expected_names],
            received: result[:received_names],
            raw_received: result[:raw_received_names],
            platform_injected: result[:platform_injected],
            reconciliation: result[:reconciliation],
            watched: result[:watched],
            failures: result[:failures],
          }
        end,
        access_log_lines: log_check[:lines],
        log_failures: log_check[:failures],
      }
      path = File.join(File.dirname(CGIEnvConvergence.access_log_path), "acceptance-result.json")
      File.write(path, JSON.pretty_generate(artifact))
      puts "结构化结果已写入: #{path}"
    end
  end
end

if __FILE__ == $PROGRAM_NAME
  success = CGIEnvConvergence::Acceptance.run
  exit(success ? 0 : 1)
end
