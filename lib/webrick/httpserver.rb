# frozen_string_literal: true
#
# httpserver.rb -- HTTPServer Class
#
# Author: IPR -- Internet Programming with Ruby -- writers
# Copyright (c) 2000, 2001 TAKAHASHI Masayoshi, GOTOU Yuuzou
# Copyright (c) 2002 Internet Programming with Ruby writers. All rights
# reserved.
#
# $IPR: httpserver.rb,v 1.63 2002/10/01 17:16:32 gotoyuzo Exp $

require 'io/wait' if RUBY_VERSION < "3.2"
require_relative 'server'
require_relative 'httputils'
require_relative 'httpstatus'
require_relative 'httprequest'
require_relative 'httpresponse'
require_relative 'httpservlet'
require_relative 'accesslog'

module WEBrick
  class HTTPServerError < ServerError; end

  ##
  # An HTTP Server

  class HTTPServer < ::WEBrick::GenericServer
    ##
    # Creates a new HTTP server according to +config+
    #
    # An HTTP server uses the following attributes:
    #
    # :AccessLog:: An array of access logs.  See WEBrick::AccessLog
    # :BindAddress:: Local address for the server to bind to
    # :DocumentRoot:: Root path to serve files from
    # :DocumentRootOptions:: Options for the default HTTPServlet::FileHandler
    # :HTTPVersion:: The HTTP version of this server
    # :Port:: Port to listen on
    # :RequestCallback:: Called with a request and response before each
    #                    request is serviced.
    # :RequestTimeout:: Maximum time to wait between requests
    # :ServerAlias:: Array of alternate names for this server for virtual
    #                hosting
    # :ServerName:: Name for this server for virtual hosting

    def initialize(config={}, default=Config::HTTP)
      super(config, default)
      @http_version = HTTPVersion::convert(@config[:HTTPVersion])

      @mount_tab = MountTable.new
      if @config[:DocumentRoot]
        mount("/", HTTPServlet::FileHandler, @config[:DocumentRoot],
              @config[:DocumentRootOptions])
      end

      unless @config[:AccessLog]
        @config[:AccessLog] = [
          [ $stderr, AccessLog::COMMON_LOG_FORMAT ],
          [ $stderr, AccessLog::REFERER_LOG_FORMAT ]
        ]
      end

      @virtual_hosts = Array.new
    end

    ##
    # Processes requests on +sock+

    def run(sock)
      while true
        req = create_request(@config)
        res = create_response(@config)
        server = self
        begin
          timeout = @config[:RequestTimeout]
          while timeout > 0
            break if sock.to_io.wait_readable(0.5)
            break if @status != :Running
            timeout -= 0.5
          end
          raise HTTPStatus::EOFError if timeout <= 0 || @status != :Running
          begin
            raise HTTPStatus::EOFError if sock.eof?
          rescue Errno::ECONNRESET
            raise HTTPStatus::EOFError
          end

          req.parse(sock)
          res.request_method = req.request_method
          res.request_uri = req.request_uri
          res.request_http_version = req.http_version
          res.keep_alive = req.keep_alive?
          server = lookup_server(req) || self
          if callback = server[:RequestCallback]
            callback.call(req, res)
          elsif callback = server[:RequestHandler]
            msg = ":RequestHandler is deprecated, please use :RequestCallback"
            @logger.warn(msg)
            callback.call(req, res)
          end
          server.service(req, res)
        rescue HTTPStatus::EOFError, HTTPStatus::RequestTimeout => ex
          res.set_error(ex)
        rescue HTTPStatus::Error => ex
          @logger.error(ex.message)
          res.set_error(ex)
        rescue HTTPStatus::Status => ex
          res.status = ex.code
        rescue StandardError => ex
          @logger.error(ex)
          res.set_error(ex, true)
        ensure
          if req.request_line
            if req.keep_alive? && res.keep_alive?
              req.fixup()
            end
            res.send_response(sock)
            server.access_log(@config, req, res)
          end
        end
        break if @http_version < "1.1"
        break unless req.keep_alive?
        break unless res.keep_alive?
      end
    end

    ##
    # Services +req+ and fills in +res+

    def service(req, res)
      if req.unparsed_uri == "*"
        if req.request_method == "OPTIONS"
          do_OPTIONS(req, res)
          raise HTTPStatus::OK
        end
        raise HTTPStatus::NotFound, "'#{req.unparsed_uri}' not found."
      end

      entry, script_name, path_info, admitted = resolve_mount(req.path)
      raise HTTPStatus::NotFound, "'#{req.path}' not found." unless entry
      unless admitted
        raise HTTPStatus::ServiceUnavailable,
              "'#{req.path}' is temporarily unavailable."
      end
      lease = entry.lease
      req.script_name = script_name
      req.path_info = path_info
      si = entry.servlet.get_instance(self, *entry.options)
      @logger.debug(format("%s is invoked.", si.class.name))
      begin
        si.service(req, res)
      ensure
        lease.leave if lease
      end
    end

    ##
    # Finds the mount for +path+ and admits one request on its lease.  If
    # the lease refuses admission but the path has already been remounted,
    # retries once against the replacement so a remount does not spuriously
    # return 503.
    #
    # Returns [entry, script_name, path_info, admitted].

    def resolve_mount(path) # :nodoc:
      entry, script_name, path_info = lookup_mount(path)
      return [nil, nil, nil, false] unless entry
      lease = entry.lease
      return [entry, script_name, path_info, true] if lease.nil?
      return [entry, script_name, path_info, true] if lease.enter

      replacement, s_name, p_info = lookup_mount(path)
      return [entry, script_name, path_info, false] if replacement.equal?(entry)
      return [nil, nil, nil, false] if replacement.nil?
      r_lease = replacement.lease
      return [replacement, s_name, p_info, true] if r_lease.nil?
      return [replacement, s_name, p_info, true] if r_lease.enter
      [replacement, s_name, p_info, false]
    end

    ##
    # The default OPTIONS request handler says GET, HEAD, POST and OPTIONS
    # requests are allowed.

    def do_OPTIONS(req, res)
      res["allow"] = "GET,HEAD,POST,OPTIONS"
    end

    ##
    # Mounts +servlet+ on +dir+ passing +options+ to the servlet at creation
    # time

    def mount(dir, servlet, *options)
      @logger.debug(sprintf("%s is mounted on %s.", servlet.inspect, dir))
      previous = @mount_tab.set(dir, servlet, options)
      previous&.lease&.close
    end

    ##
    # Mounts +servlet+ on +dir+ for a limited time and returns a
    # WEBrick::HTTPServer::MountLease.
    #
    # +ttl+ is the lifetime in seconds.  +expires_at+ may be used instead
    # of +ttl+.  At expiry the mount immediately stops accepting new
    # requests; requests that already entered the servlet may continue for
    # at most +drain_timeout+ seconds before the lease is forcibly closed.
    #
    # Cleanup removes the mount only while the same lease is still mounted.
    # Mounting another servlet on the same path replaces the lease, and the
    # old lease's cleanup will not remove the replacement.
    #
    # +options+ is an Array of arguments passed to the servlet at creation
    # time.  Pass an explicit Array (for example <tt>[]</tt>) when no
    # options are needed.
    def mount_temporary(dir, servlet, options = [], ttl: nil,
                        expires_at: nil, drain_timeout: 0)
      raise ArgumentError, "specify either ttl or expires_at" if ttl && expires_at
      if ttl
        raise ArgumentError, "ttl must be positive" unless ttl > 0
        expires_at = Time.now + ttl
      end
      raise ArgumentError, "ttl or expires_at is required" unless expires_at
      expires_at = Time.at(expires_at) if expires_at.is_a?(Numeric)
      raise ArgumentError, "expires_at must be a Time" unless expires_at.is_a?(Time)
      raise ArgumentError, "drain_timeout must not be negative" if drain_timeout < 0

      options ||= []
      raise ArgumentError, "options must be an Array" unless options.is_a?(Array)

      lease = MountLease.new(@mount_tab, dir, servlet, options,
                             expires_at: expires_at,
                             drain_timeout: drain_timeout,
                             logger: @logger)
      @logger.debug(sprintf("temporary mount %s on %s (token=%s, expires_at=%s, drain=%.3fs).",
                            servlet.inspect, dir, lease.token, expires_at, drain_timeout))
      previous = @mount_tab.set(dir, servlet, options, lease)
      previous&.lease&.close
      lease.start
      lease
    end

    ##
    # Mounts +proc+ or +block+ on +dir+ and calls it with a
    # WEBrick::HTTPRequest and WEBrick::HTTPResponse

    def mount_proc(dir, proc=nil, &block)
      proc ||= block
      raise HTTPServerError, "must pass a proc or block" unless proc
      mount(dir, HTTPServlet::ProcHandler.new(proc))
    end

    ##
    # Unmounts +dir+

    def unmount(dir)
      @logger.debug(sprintf("unmount %s.", dir))
      entry = @mount_tab.extract(dir)
      entry&.lease&.close
      entry && [ entry.servlet, entry.options ]
    end
    alias umount unmount

    ##
    # Finds a servlet for +path+

    def search_servlet(path)
      entry, script_name, path_info = lookup_mount(path)
      return unless entry
      return if entry.lease && !entry.lease.accepting?
      [ entry.servlet, entry.options, script_name, path_info ]
    end

    ##
    # Finds the mount entry for +path+, including leases that have expired
    # but are still draining.  Used by #service to reject new requests while
    # allowing already-entered requests to finish.

    def lookup_mount(path) # :nodoc:
      @mount_tab.search(path)
    end

    ##
    # Adds +server+ as a virtual host.

    def virtual_host(server)
      @virtual_hosts << server
      @virtual_hosts = @virtual_hosts.sort_by{|s|
        num = 0
        num -= 4 if s[:BindAddress]
        num -= 2 if s[:Port]
        num -= 1 if s[:ServerName]
        num
      }
    end

    ##
    # Finds the appropriate virtual host to handle +req+

    def lookup_server(req)
      @virtual_hosts.find{|s|
        (s[:BindAddress].nil? || req.addr[3] == s[:BindAddress]) &&
        (s[:Port].nil?        || req.port == s[:Port])           &&
        ((s[:ServerName].nil?  || req.host == s[:ServerName]) ||
         (!s[:ServerAlias].nil? && s[:ServerAlias].find{|h| h === req.host}))
      }
    end

    ##
    # Logs +req+ and +res+ in the access logs.  +config+ is used for the
    # server name.

    def access_log(config, req, res)
      param = AccessLog::setup_params(config, req, res)
      @config[:AccessLog].each{|logger, fmt|
        logger << AccessLog::format(fmt+"\n", param)
      }
    end

    ##
    # Creates the HTTPRequest used when handling the HTTP
    # request. Can be overridden by subclasses.
    def create_request(with_webrick_config)
      HTTPRequest.new(with_webrick_config)
    end

    ##
    # Creates the HTTPResponse used when handling the HTTP
    # request. Can be overridden by subclasses.
    def create_response(with_webrick_config)
      HTTPResponse.new(with_webrick_config)
    end

    ##
    # Shuts down the server, closing any temporary mounts first.

    def shutdown
      @mount_tab.shutdown
      super
    end

    ##
    # Mount table for the path a servlet is mounted on in the directory space
    # of the server.  Users of WEBrick can only access this indirectly via
    # WEBrick::HTTPServer#mount, WEBrick::HTTPServer#unmount and
    # WEBrick::HTTPServer#search_servlet

    class MountTable # :nodoc:
      Entry = Struct.new(:servlet, :options, :lease)

      def initialize
        @tab = Hash.new
        @mutex = Mutex.new
        compile
      end

      def [](dir)
        entry = @mutex.synchronize { @tab[normalize(dir)] }
        entry && [ entry.servlet, entry.options ]
      end

      def []=(dir, val)
        servlet, options = val
        set(dir, servlet, options)
        val
      end

      def set(dir, servlet, options, lease = nil)
        @mutex.synchronize do
          previous = @tab[normalize(dir)]
          @tab[normalize(dir)] = Entry.new(servlet, options, lease)
          compile
          previous
        end
      end

      def delete(dir)
        @mutex.synchronize do
          entry = @tab.delete(normalize(dir))
          compile
          entry && [ entry.servlet, entry.options ]
        end
      end

      # Removes +dir+ from the table and returns its entry.
      def extract(dir)
        @mutex.synchronize do
          entry = @tab.delete(normalize(dir))
          compile
          entry
        end
      end

      # Removes +dir+ only while it is still owned by +lease+.
      #
      # Returns :deleted when this call removed the lease's own mount,
      # :superseded when another mount now owns the path (the replacement
      # must be left alone) and :absent when the path is already empty.
      def remove(dir, lease)
        @mutex.synchronize do
          key = normalize(dir)
          entry = @tab[key]
          return :absent unless entry
          return :superseded unless entry.lease.equal?(lease)
          @tab.delete(key)
          compile
          :deleted
        end
      end

      def scan(path)
        @mutex.synchronize do
          @scanner =~ path
          [ $&, $' ]
        end
      end

      # Returns [entry, script_name, path_info] for +path+.
      def search(path)
        @mutex.synchronize do
          @scanner =~ path
          [ @tab[$&], $&, $' ]
        end
      end

      def shutdown
        leases = @mutex.synchronize { @tab.values.map(&:lease).compact.uniq }
        leases.each(&:close)
      end

      private

      def compile
        k = @tab.keys
        k.sort!
        k.reverse!
        k.collect!{|path| Regexp.escape(path) }
        @scanner = Regexp.new("\\A(" + k.join("|") +")(?=/|\\z)")
      end

      def normalize(dir)
        ret = dir ? dir.dup : +""
        ret.sub!(%r|/+\z|, "")
        ret
      end
    end

    ##
    # A time-limited mount returned by WEBrick::HTTPServer#mount_temporary.
    #
    # The lease starts accepting requests immediately and stops accepting
    # new requests at its expiry.  Requests already inside the servlet get a
    # bounded grace period (+drain_timeout+) to finish; once that elapses the
    # lease is closed and reports itself as expired even if a request is
    # still running.
    #
    # Cleanup is identity-checked: it removes the mount only if the mount
    # table still points at this exact lease.  If the path was remounted in
    # the meantime, the replacement is preserved.

    class MountLease
      attr_reader :dir, :servlet, :options, :token, :expires_at,
                  :drain_timeout

      def initialize(mount_tab, dir, servlet, options, expires_at:,
                     drain_timeout:, logger:)
        @mount_tab = mount_tab
        @dir = dir
        @servlet = servlet
        @options = options
        @expires_at = expires_at
        @drain_timeout = drain_timeout
        @logger = logger
        @token = Object.new
        @state = :live
        @inflight = 0
        @mutex = Mutex.new
        @cond = ConditionVariable.new
        @thread = nil
      end

      # Current state: :live, :draining or :closed.
      def state
        @mutex.synchronize { @state }
      end
      alias state_name state

      # True while new requests may enter this mount.
      def accepting?
        @mutex.synchronize { accepting_locked? }
      end

      # True once the lease has stopped accepting requests, whether or not
      # requests that already entered are still draining.
      def expired?
        !accepting?
      end

      # True once the grace period has elapsed after expiry, or the lease
      # was cancelled or superseded by a remount.
      def closed?
        @mutex.synchronize { @state == :closed }
      end

      def inflight
        @mutex.synchronize { @inflight }
      end

      # Admits one request.  Returns false without counting the request if
      # the lease no longer accepts new work.
      def enter
        @mutex.synchronize do
          expire_locked
          return false unless @state == :live
          @inflight += 1
          true
        end
      end

      # Releases a request admitted by #enter.
      def leave
        @mutex.synchronize do
          @inflight -= 1
          @cond.broadcast if @inflight <= 0
        end
        nil
      end

      # Stops the lease from being mounted, cancels its reaper, and removes
      # the mount if this lease still owns the path.  A replacement mount is
      # left untouched.
      def close
        stop_reaper
        @mutex.synchronize do
          @state = :closed
          @cond.broadcast
        end
        reap
        nil
      end

      # Ends the lease before its deadline: stop accepting, wait up to
      # +timeout+ seconds for in-flight requests, then close and remove the
      # mount (only if this lease still owns the path).
      def cancel(timeout: drain_timeout)
        stop_reaper
        @mutex.synchronize do
          @state = :draining if @state == :live
        end
        finish(timeout)
      end

      def start
        @thread = Thread.new do
          Thread.current.name = "webrick-mount-lease" if Thread.current.respond_to?(:name=)
          wait_until_expiry
          expire
          finish(drain_timeout, wait_for_deadline: true)
        end
        self
      end

      # Ends the lease immediately and removes the mount if this lease still
      # owns the path.  Used when the server shuts down or the path is
      # remounted.
      def shutdown
        close
      end

      def state_name
        state
      end

      # True while a reaper thread is waiting to expire this lease.
      def scheduled?
        thread = @mutex.synchronize { @thread }
        !!(thread && thread.alive?)
      end

      def to_s
        "#<#{self.class.name} dir=#{@dir.inspect} state=#{state_name} inflight=#{inflight}>"
      end
      alias inspect to_s

      private

      def wait_until_expiry
        loop do
          remaining = @expires_at - Time.now
          return if remaining <= 0
          sleep([remaining, 0.5].min)
          return if @state != :live
        end
      end

      def expire
        @mutex.synchronize { expire_locked }
      end

      # Caller must hold @mutex.
      def expire_locked
        return unless @state == :live
        return if Time.now < @expires_at
        @state = :draining
        @logger.debug(sprintf("temporary mount on %s expired (inflight=%d).",
                              @dir, @inflight))
      end

      # Caller must hold @mutex.
      def accepting_locked?
        expire_locked
        @state == :live
      end

      def finish(timeout, wait_for_deadline: false)
        deadline = monotonic_now + timeout
        @mutex.synchronize do
          while @state != :closed
            remaining = deadline - monotonic_now
            if wait_for_deadline
              break if remaining <= 0
            else
              break if @inflight <= 0 || remaining <= 0
            end
            @cond.wait(@mutex, remaining)
          end
          @state = :closed
          @cond.broadcast
        end
        reap
      end

      def reap
        case @mount_tab.remove(@dir, self)
        when :deleted
          @logger.debug(sprintf("temporary mount on %s removed.", @dir))
        when :superseded
          @logger.debug(sprintf("temporary mount on %s superseded; replacement kept.",
                                @dir))
        end
        nil
      end

      def stop_reaper
        thread = @thread
        return unless thread
        @thread = nil
        thread.kill if thread.alive? && thread != Thread.current
      end

      def monotonic_now
        Process.clock_gettime(Process::CLOCK_MONOTONIC)
      end
    end
  end
end
