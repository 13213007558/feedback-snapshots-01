require 'uri'

module Net
  module SSH
    # A resolved description of the SSH route that Net::SSH.start will actually
    # use after ssh_config, the Net::SSH.default_configuration hook and the
    # explicit options have been merged.
    #
    # A route is identified by the full tuple the approval check judges:
    #
    # * the actual remote +user+ (positional argument, ssh_config User or the
    #   local user fallback),
    # * the final target +host+ and +port+ (after HostName / :host_name and
    #   Port / :port),
    # * the ordered relay jumps (+jumps+), each with its own user/host/port,
    # * and the proxy object that carries the route (nil for a direct route).
    #
    # Two aliases that resolve to the same final target but use different jump
    # ports are therefore different routes: matching only the target host would
    # approve a relay path the operations registry never registered.
    class Route
      # The SSH port used when a jump or target specification omits a port.
      DEFAULT_PORT = 22

      # The host name originally passed to Net::SSH.start / prepare_route, before
      # ssh_config's HostName (:host_name) canonicalization.
      attr_reader :original_host

      # The actual remote user the session authenticates as.
      attr_reader :user

      # The final target host (the host the SSH transport connects to).
      attr_reader :host

      # The final target port.
      attr_reader :port

      # The resolved proxy factory (Net::SSH::Proxy::* or a caller supplied
      # socket factory), or nil/false for a direct connection.
      attr_reader :proxy

      # The ordered relay hops toward the final target (an Array of Hop).
      attr_reader :jumps

      # A coarse source/kind label for the route: :direct, :jump, :command,
      # :http, :https, :socks4, :socks5, :proxy or :custom.
      attr_reader :source

      # The fully merged options hash the connection was resolved from.
      attr_reader :options

      def initialize(original_host: nil, user:, host:, port: nil, proxy: nil,
                     jumps: [], source: nil, options: {})
        @original_host = original_host.to_s
        @user = user.to_s
        @host = host.to_s
        @port = (port || DEFAULT_PORT).to_i
        @proxy = proxy
        @jumps = Array(jumps).map { |jump| jump.is_a?(Hop) ? jump : Hop.coerce(jump) }.freeze
        @source = source || infer_source(proxy)
        @options = options || {}

        freeze_identity
      end

      # Resolves a Route from the already merged +options+ and the finalized
      # +host+ / +user+. This is the single place that turns the three route
      # sources (direct, ssh_config relay, program-passed proxy) into the same
      # observable descriptor the approval check and the transport share.
      #
      # Options may be passed as a Hash or as keyword arguments; keyword
      # arguments are merged into the Hash (keywords win).
      def self.resolve(host, user, options = nil, original_host: nil, **keyword_options)
        options =
          if options.nil?
            keyword_options
          elsif options.is_a?(Hash)
            keyword_options.empty? ? options : options.merge(keyword_options)
          else
            raise ArgumentError, "Route.resolve options must be a Hash, got #{options.class}"
          end
        options ||= {}
        proxy = options[:proxy]
        proxy = nil if proxy == false

        new(
          original_host: original_host || host,
          user: user,
          host: options[:host_name] || host,
          port: options[:port] || DEFAULT_PORT,
          proxy: proxy,
          jumps: Hop.extract_chain(proxy),
          options: options
        )
      end

      # True when the route opens a TCP connection straight to the final target
      # without a proxy or relay.
      def direct?
        @proxy.nil?
      end

      # True when the route goes through at least one proxy/relay hop.
      def proxied?
        !direct?
      end

      # The final target endpoint as a Hash.
      def target
        { host: host, port: port }
      end

      # The comparable identity tuple used by RouteApproval rules.
      def identity
        {
          user: user,
          host: host,
          port: port,
          jumps: jumps.map(&:identity)
        }
      end

      # A stable, order-sensitive key for the whole route including every jump
      # hop's user, host and port.
      def canonical_key
        [
          user,
          host.downcase,
          port,
          jumps.map { |hop| [hop.user, hop.host&.downcase, hop.port] }
        ]
      end

      # A human readable description, e.g.
      # +deploy@10.0.0.10:2200 (ops@jump.internal:2201 -> ...)+.
      def describe
        path = direct? ? 'direct' : jumps.map(&:describe).join(' -> ')
        "#{user}@#{host}:#{port} via #{path}"
      end

      def to_h
        identity.merge(source: source, proxy_class: proxy&.class&.name)
      end

      def inspect
        "#<Net::SSH::Route #{describe}>"
      end

      # Connects using this prepared route's merged options snapshot. Extra
      # +options+ are layered on top (for example test doubles or a logger).
      # Because the snapshot already contains the resolved :proxy and all
      # merged values, a configuration change made after the route was
      # prepared does not move the connection to another proxy or jump port.
      def start(extra_options = {}, &block)
        Net::SSH.start(original_host, user, options.merge(extra_options), &block)
      end

      private

      def freeze_identity
        @original_host.freeze
        @user.freeze
        @host.freeze
        @port.freeze
        @source.freeze
      end

      def infer_source(proxy)
        return :direct if proxy.nil?

        if proxy.respond_to?(:jump_proxies)
          :jump
        elsif proxy.respond_to?(:proxy_host) && proxy.respond_to?(:proxy_port)
          proxy.class.name.to_s.split('::').last.downcase.to_sym
        elsif proxy.respond_to?(:command_line_template)
          :command
        else
          :custom
        end
      end
    end

    # One relay/proxy hop in a Route. Structured proxies (Proxy::Jump,
    # Proxy::HTTP, Proxy::SOCKS*) expose a concrete endpoint; an arbitrary
    # Proxy::Command or custom in-memory factory may only expose a template or
    # class name, which is kept as +template+ for observability.
    class Hop
      attr_reader :kind, :user, :host, :port, :template

      def initialize(kind:, host: nil, port: nil, user: nil, template: nil)
        @kind = kind.to_sym
        @user = user.nil? ? nil : user.to_s
        @host = host.nil? ? nil : host.to_s
        @port = (port || Route::DEFAULT_PORT).to_i
        @template = template
      end

      # Builds a Hop from a Hop, a Hash descriptor or a "[user@]host[:port]"
      # jump specification string.
      def self.coerce(value)
        case value
        when Hop then value
        when Hash
          new(
            kind: value[:kind] || value['kind'] || :jump,
            host: value[:host] || value['host'],
            port: value[:port] || value['port'],
            user: value[:user] || value['user'],
            template: value[:template] || value['template']
          )
        when String then parse_spec(value)
        else
          new(kind: :custom, template: value.inspect)
        end
      end

      # Parses one OpenSSH-style jump specification ([user@]host[:port], IPv6
      # bracketed). Malformed specs are retained as an unstructured template
      # rather than raising here; the proxy itself validates them when opened.
      def self.parse_spec(spec)
        uri = URI.parse("ssh://#{spec}")
        new(kind: :jump, user: uri.user, host: uri.host, port: uri.port)
      rescue URI::InvalidURIError
        new(kind: :jump, template: spec)
      end

      # Extracts the ordered hops a resolved proxy object represents.
      def self.extract_chain(proxy)
        return [] if proxy.nil?

        if proxy.respond_to?(:jump_proxies)
          proxy.jump_proxies.to_s.split(',').map(&:strip).reject(&:empty?).map { |spec| parse_spec(spec) }
        elsif proxy.respond_to?(:proxy_host) && proxy.respond_to?(:proxy_port)
          proxy_user = proxy.options.is_a?(Hash) ? proxy.options[:user] : nil
          kind = proxy.class.name.to_s.split('::').last.downcase.to_sym
          [new(kind: kind, host: proxy.proxy_host, port: proxy.proxy_port, user: proxy_user)]
        elsif proxy.respond_to?(:command_line_template)
          [new(kind: :command, template: proxy.command_line_template)]
        else
          [new(kind: :custom, template: proxy.class.name)]
        end
      end

      def identity
        { kind: kind, user: user, host: host, port: port }
      end

      def to_h
        identity
      end

      def describe
        return template.to_s if host.nil?

        endpoint = +''
        endpoint << "#{user}@" if user
        endpoint << (host.include?(':') && !host.start_with?('[') ? "[#{host}]" : host)
        endpoint << ":#{port}"
        endpoint
      end

      def ==(other)
        other.is_a?(Hop) && identity == other.identity
      end

      alias_method :eql?, :==
    end

    # A registry of routes operations has approved. Register Route objects,
    # Hash descriptors (or "[user@]host[:port]" strings) with #allow /
    # #register, or build one from an array passed to the constructor.
    #
    #   approval = Net::SSH::RouteApproval.new([
    #     { user: 'deploy', host: '10.0.0.10', port: 2200,
    #       jumps: [{ user: 'ops', host: 'jump.internal', port: 2201 }] },
    #     { user: 'deploy', host: '10.0.0.10', port: 2200,
    #       jumps: [{ user: 'ops', host: 'jump.internal', port: 2202 }] }
    #   ])
    #
    #   Net::SSH.start('svc-a', 'deploy', config: 'ssh_config',
    #                  route_approval: approval)
    #
    # Matching is order-sensitive on the full jump chain. A Hash rule omitting
    # a dimension (including :jumps) leaves that dimension unconstrained;
    # registering a Route object (for example from Net::SSH.prepare_route)
    # binds the complete identity, including every jump port.
    class RouteApproval
      # The individual rules backing this registry.
      attr_reader :rules

      def initialize(routes = [])
        @rules = Array(routes).map { |descriptor| RouteRule.coerce(descriptor) }
      end

      # Adds one approved route descriptor and returns self, so registries can
      # be built fluently: +approval.allow(route).allow(another)+.
      def allow(route)
        @rules << RouteRule.coerce(route)
        self
      end
      alias register allow
      alias_method :<<, :allow

      # Returns true when at least one registered rule matches the resolved
      # route. An empty registry approves nothing (fail closed).
      def approved?(route)
        @rules.any? { |rule| rule.matches?(route) }
      end

      # Returns +route+ when approved; raises RouteNotApproved otherwise.
      def check!(route)
        return route if approved?(route)

        raise RouteNotApproved.new(route)
      end

      # Makes a registry usable as a callable :route_approval value.
      def call(route)
        approved?(route)
      end

      def size
        @rules.size
      end

      # Coerces the many accepted :route_approval / :approved_routes shapes into
      # something Net::SSH can enforce: a RouteApproval, a callable or an
      # object responding to #approved? / #check!.
      def self.coerce(value)
        case value
        when RouteApproval then value
        when Array then new(value)
        when Hash then new([value])
        when Proc then value
        else
          unless value.respond_to?(:check!) || value.respond_to?(:approved?) || value.respond_to?(:call)
            raise ArgumentError,
                  'Net::SSH :route_approval must be a Net::SSH::RouteApproval, an Array/Hash ' \
                  "of route descriptors, or a callable; got #{value.class}"
          end

          value
        end
      end

      # Enforces an already coerced approval value against +route+.
      def self.enforce!(approval, route)
        if approval.respond_to?(:check!)
          approval.check!(route)
        elsif approval.respond_to?(:approved?)
          raise RouteNotApproved.new(route) unless approval.approved?(route)
        else
          raise RouteNotApproved.new(route) unless approval.call(route)
        end

        route
      end
    end

    # One approval rule: either a predicate callable or a normalized identity
    # compared dimension by dimension against a resolved Route.
    class RouteRule
      def initialize(identity = nil, &predicate)
        @identity = normalize_identity(identity || {})
        @predicate = predicate
      end

      def self.coerce(descriptor)
        case descriptor
        when RouteRule then descriptor
        when Route then new(descriptor.identity)
        when Hash then new(descriptor)
        when Proc then new(&descriptor)
        when String then new(jumps: [descriptor]) # a jump spec alone cannot name target; kept as hop rule
        else
          if descriptor.respond_to?(:approved?)
            new { |route| descriptor.approved?(route) }
          elsif descriptor.respond_to?(:call)
            new(&descriptor)
          else
            raise ArgumentError, "unsupported route approval rule: #{descriptor.inspect}"
          end
        end
      end

      def matches?(route)
        return @predicate.call(route) if @predicate

        identity = @identity
        matches_value?(identity[:user], route.user) &&
          matches_value?(identity[:host], route.host, ignore_case: true) &&
          matches_port?(identity[:port], route.port) &&
          matches_jumps?(identity[:jumps], route.jumps)
      end

      private

      def normalize_identity(identity)
        {
          user: identity[:user] || identity['user'],
          host: identity[:host] || identity['host'] || identity[:target_host],
          port: identity[:port] || identity['port'] || identity[:target_port],
          jumps: identity.key?(:jumps) ? identity[:jumps] : identity[:hops]
        }
      end

      def matches_value?(expected, actual, ignore_case: false)
        return true if expected.nil?

        case expected
        when Regexp then actual.to_s.match?(expected)
        when Proc then expected.call(actual)
        when Symbol then expected == actual.to_sym
        else
          if ignore_case
            expected.to_s.downcase == actual.to_s.downcase
          else
            expected == actual
          end
        end
      end

      def matches_port?(expected, actual)
        return true if expected.nil?

        expected.to_i == actual.to_i
      end

      def matches_jumps?(expected_jumps, actual_jumps)
        return true if expected_jumps.nil?

        expected_hops = Array(expected_jumps)

        # An explicitly empty jump list registers a direct route.
        return actual_jumps.empty? if expected_hops.empty?

        return false unless expected_hops.size == actual_jumps.size

        expected_hops.each_with_index.all? do |rule_hop, index|
          actual_hop = actual_jumps[index]
          rule = Hop.coerce(rule_hop)

          matches_value?(rule.user, actual_hop.user) &&
            matches_value?(rule.host, actual_hop.host, ignore_case: true) &&
            matches_port?(rule.port, actual_hop.port) &&
            matches_kind?(rule_hop, rule, actual_hop)
        end
      end

      # Kind is part of the identity for Route-derived rules (Hop#identity
      # always carries it) and for Hash rules that name :kind explicitly;
      # hand-written endpoint descriptors otherwise compare the network tuple.
      def matches_kind?(raw_rule, rule_hop, actual_hop)
        explicit_kind = raw_rule.is_a?(Hash) && (raw_rule.key?(:kind) || raw_rule.key?('kind'))
        !explicit_kind || rule_hop.kind == actual_hop.kind
      end
    end
  end
end
