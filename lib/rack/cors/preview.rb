# frozen_string_literal: true

require 'rack'
require 'rack/mock'

module Rack
  class Cors
    # Read-only dry run of a Batch against one concrete request.
    #
    # The trace walks the batch groups in the exact order used by
    # Rack::Cors#match_resource and invokes the same predicate methods
    # (Resources#matching_origin / allow_origin?, Resource#matches_path? /
    # match?). The final verdict and headers are computed by a throwaway
    # Rack::Cors middleware running the candidate groups through the real
    # call -> process_preflight / process_cors path, so a preview can never
    # drift from the behaviour the confirmed batch will serve.
    class Preview
      Step = Struct.new(:order, :kind, :group_index, :resource_index,
                        :title, :detail, :matched, :verdict, keyword_init: true)

      Prediction = Struct.new(:status, :headers, :preflight, :hit, :miss_reason,
                              keyword_init: true)

      NULL_APP = ->(_env) { [200, { 'content-type' => 'application/json' }, ['rack-cors-preview']] }.freeze

      # A self-contained explanation of one candidate request evaluation.
      class Report
        attr_reader :batch, :request_descriptor, :env, :path, :steps,
                    :prediction, :winner_group_index, :winner_resource_index

        def initialize(batch:, request_descriptor:, env:, path:, steps:,
                       prediction:, winner_group_index:, winner_resource_index:)
          @batch = batch
          @request_descriptor = request_descriptor
          @env = env
          @path = path
          @steps = steps
          @prediction = prediction
          @winner_group_index = winner_group_index
          @winner_resource_index = winner_resource_index
        end

        def preflight?
          !!prediction.preflight
        end

        def hit?
          !!prediction.hit
        end

        def miss_reason
          prediction.miss_reason
        end

        def winner?
          !winner_group_index.nil?
        end

        def effective_group
          winner? ? batch.groups[winner_group_index] : nil
        end

        def effective_resource
          winner? ? effective_group.resources[winner_resource_index] : nil
        end

        def cors_headers
          prediction.headers.each_with_object({}) do |(key, value), out|
            out[key.to_s.downcase] = value if key.to_s.downcase.start_with?('access-control-')
          end
        end

        def decision_label
          if preflight?
            hit? ? '预检命中 preflight-hit' : "预检未命中 preflight-miss (#{miss_reason})"
          elsif hit?
            '跨域业务请求命中 hit'
          else
            "跨域业务请求未命中 miss (#{miss_reason})"
          end
        end

        def to_h
          {
            batch_id: batch.id,
            batch_fingerprint: batch.fingerprint,
            request: request_descriptor,
            path: path,
            preflight: preflight?,
            hit: hit?,
            miss_reason: miss_reason,
            decision: decision_label,
            winner: winner? ? {
              group_index: winner_group_index,
              resource_index: winner_resource_index,
              path: effective_resource.path,
              methods: effective_resource.methods
            } : nil,
            steps: steps.map(&:to_h),
            predicted_status: prediction.status,
            predicted_cors_headers: cors_headers
          }
        end

        def to_text(io = $stdout)
          TextRenderer.new(self, io).render
          io
        end
      end

      # Builds the Rack env for a operator-friendly request descriptor. This is
      # the single env constructor shared by preview and live replay.
      def self.env_for(request)
        if request.is_a?(Hash) && request.key?('REQUEST_METHOD')
          return request.dup
        end

        unless request.is_a?(Hash)
          raise ArgumentError, "preview request must be a Hash descriptor or Rack env, got #{request.class}"
        end

        method = (request[:method] || request['method'] || 'GET').to_s.upcase
        path = request[:path] || request['path'] || '/'
        env = Rack::MockRequest.env_for(path, method: method)

        origin = request[:origin] || request['origin']
        env[Rack::Cors::HTTP_ORIGIN] = origin.to_s if origin

        request_method = request[:preflight_method] ||
                         request['preflight_method'] ||
                         request[:request_method] || request['request_method']
        if request_method
          env[Rack::Cors::HTTP_ACCESS_CONTROL_REQUEST_METHOD] = request_method.to_s.upcase
        end

        request_headers = request[:request_headers] || request['request_headers']
        env[Rack::Cors::HTTP_ACCESS_CONTROL_REQUEST_HEADERS] = request_headers.to_s if request_headers

        env
      end

      def self.run(batch, request)
        new(batch).run(request)
      end

      def initialize(batch)
        @batch = batch
      end

      def run(request)
        descriptor = request.is_a?(Hash) && !request.key?('REQUEST_METHOD') ? request : {}
        env = self.class.env_for(request)

        shadow = Rack::Cors.new(NULL_APP, configuration: Configuration.new(@batch.groups))
        path = shadow.send(:evaluate_path, env)

        tracer = Tracer.new(@batch, env, path)
        steps, winner = tracer.trace

        status, headers, _body = shadow.call(env)
        result = env[Rack::Cors::ENV_KEY]
        prediction = Prediction.new(
          status: status,
          headers: headers || {},
          preflight: result&.preflight?,
          hit: result&.hit?,
          miss_reason: result&.miss_reason
        )

        Report.new(
          batch: @batch,
          request_descriptor: descriptor,
          env: env,
          path: path,
          steps: steps,
          prediction: prediction,
          winner_group_index: winner[0],
          winner_resource_index: winner[1]
        )
      end

      # Walks groups/resources in production order while recording each
      # predicate decision for the operator explanation.
      class Tracer
        def initialize(batch, env, path)
          @batch = batch
          @env = env
          @path = path
          @origin = env[Rack::Cors::HTTP_ORIGIN]
          @steps = []
          @order = 0
          @winner_group_index = nil
          @winner_resource_index = nil
        end

        def trace
          @batch.groups.each_with_index do |group, group_index|
            trace_group(group, group_index)
            break if @winner_resource_index
          end
          [@steps, [@winner_group_index, @winner_resource_index]]
        end

        private

        def add_step(attrs)
          @order += 1
          step = Step.new(order: @order, **attrs)
          @steps << step
          step
        end

        def trace_group(group, group_index)
          if group.public_resources?
            add_step(
              kind: :origin_gate, group_index: group_index, resource_index: nil,
              matched: true, verdict: :origin_public,
              title: "第 #{group_index + 1} 组 allow 块 · 来源闸门",
              detail: "本组声明 origins '*'（公共资源），任意 Origin 直接通过；配置来源: [*]"
            )
          else
            matched_origin = group.matching_origin(@origin, @env)
            specs = group.origin_specs.map { |origin| describe_origin(origin) }
            if matched_origin
              add_step(
                kind: :origin_gate, group_index: group_index, resource_index: nil,
                matched: true, verdict: :origin_matched,
                title: "第 #{group_index + 1} 组 allow 块 · 来源闸门",
                detail: "Origin #{label(@origin)} 命中来源 #{describe_origin(matched_origin)}；本组来源列表: [#{specs.join(', ')}]"
              )
            else
              add_step(
                kind: :origin_gate, group_index: group_index, resource_index: nil,
                matched: false, verdict: :origin_mismatch,
                title: "第 #{group_index + 1} 组 allow 块 · 来源闸门",
                detail: "Origin #{label(@origin)} 不在本组来源列表 [#{specs.join(', ')}] 中 → 跳过本组，继续评估下一组"
              )
              return
            end
          end

          group.resources.each_with_index do |resource, resource_index|
            path_matched = resource.matches_path?(@path)
            if path_matched
              if_ok = resource.if_proc.nil? || resource.if_proc.call(@env)
            else
              if_ok = nil
            end
            resource_matched = path_matched && if_ok

            add_step(
              kind: :resource_match, group_index: group_index, resource_index: resource_index,
              matched: resource_matched,
              verdict: resource_matched ? :resource_match : (path_matched ? :if_rejected : :path_mismatch),
              title: "第 #{group_index + 1} 组 · 第 #{resource_index + 1} 条 resource #{path_label(resource.path)}",
              detail: resource_detail(resource, path_matched, if_ok)
            )

            if resource_matched
              @winner_group_index = group_index
              @winner_resource_index = resource_index
              add_step(
                kind: :winner, group_index: group_index, resource_index: resource_index,
                matched: true, verdict: :winner,
                title: '★ 首个命中规则 —— 对该请求实际生效的规则',
                detail: '匹配按组顺序、组内 resource 顺序进行；第一条路径与 if 均通过的规则立即返回，后续组及组内后续 resource 不再评估。'
              )
              return
            end
          end

          add_step(
            kind: :group_no_match, group_index: group_index, resource_index: nil,
            matched: false, verdict: :no_path_in_group,
            title: "第 #{group_index + 1} 组 · 路径层无命中",
            detail: '来源已通过，但本组没有 resource 的路径/条件匹配该请求路径 → 继续评估下一组。'
          )
        end

        def resource_detail(resource, path_matched, if_ok)
          method_list = resource.methods.map { |m| m.to_s.upcase }.join(', ')
          parts = ["配置方法: [#{method_list}]", "路径正则 #{resource.pattern.inspect} 对 #{@path.inspect}: #{path_matched ? '匹配' : '不匹配'}"]
          if resource.if_proc
            parts << (if_ok ? 'if 条件: 通过' : 'if 条件: 不通过')
          else
            parts << 'if 条件: 无（恒通过）'
          end
          parts.join('；')
        end

        def path_label(path)
          path.respond_to?(:to_str) ? path.to_str.inspect : path.inspect
        end

        def label(value)
          value.nil? ? '(无 Origin)' : value.to_s
        end

        def describe_origin(origin)
          case origin
          when Regexp then "/#{origin.source}/"
          when Proc then '<Proc>'
          else origin.to_s
          end
        end
      end

      # Human-readable, operator-facing ordered explanation (Chinese).
      class TextRenderer
        MARK = {
          origin_matched: '[来源命中]',
          origin_public: '[公共来源]',
          origin_mismatch: '[来源不匹配]',
          resource_match: '[路径命中]',
          path_mismatch: '[路径不匹配]',
          if_rejected: '[条件拒绝]',
          winner: '[生效规则]',
          no_path_in_group: '[本组未命中]'
        }.freeze

        def initialize(report, io)
          @report = report
          @io = io
        end

        def render
          r = @report
          @io.puts '=' * 78
          @io.puts '只读预演 DRY-RUN（不触碰线上已装配置，不产生真实响应）'
          @io.puts "批次: #{r.batch.id}  规则版本指纹: #{r.batch.fingerprint}"
          @io.puts "请求: #{request_line(r)}"
          @io.puts "  Origin: #{r.env[Rack::Cors::HTTP_ORIGIN] || '(无)'}"
          acrm = r.env[Rack::Cors::HTTP_ACCESS_CONTROL_REQUEST_METHOD]
          if acrm
            @io.puts "  Access-Control-Request-Method: #{acrm}"
            @io.puts "  Access-Control-Request-Headers: #{r.env[Rack::Cors::HTTP_ACCESS_CONTROL_REQUEST_HEADERS] || '(未声明)'}"
          end
          @io.puts '-' * 78
          @io.puts '实际匹配顺序（与线上中间件共用同一套组/资源顺序和判定逻辑）:'
          r.steps.each do |step|
            marker = MARK[step.verdict] || "[#{step.verdict}]"
            @io.puts "  #{format_order(step.order)} #{marker} #{step.title}"
            @io.puts "      #{step.detail}"
          end
          @io.puts '-' * 78
          @io.puts "预演结论: #{r.decision_label}"
          headers = r.cors_headers
          if headers.any?
            @io.puts '候选批次经真实中间件路径计算出的生效 CORS 响应头:'
            headers.sort.each { |key, value| @io.puts "  #{key}: #{value}" }
          else
            @io.puts '该请求不会得到任何 Access-Control-Allow-* 响应头（浏览器跨域校验将拦截）。'
          end
          @io.puts '=' * 78
        end

        private

        def request_line(r)
          method = r.env[Rack::Cors::REQUEST_METHOD]
          path = r.path
          acrm = r.env[Rack::Cors::HTTP_ACCESS_CONTROL_REQUEST_METHOD]
          acrm ? "#{method} #{path}（预检，请求方法 #{acrm}）" : "#{method} #{path}"
        end

        def format_order(order)
          format('%<order>2d.', order: order)
        end
      end
    end
  end
end
