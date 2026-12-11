# frozen_string_literal: false
require 'socket'
require 'openssl'
require_relative 'drb'
require 'singleton'

module DRb

  # The protocol for DRb over an SSL socket
  #
  # The URI for a DRb socket over SSL is:
  # <code>drbssl://<host>:<port>?<option></code>.  The option is optional
  #
  # SSL is configured by the :SSL* config options.  See
  # DRb::DRbSSLSocket::SSLConfig.new for them.
  #
  # You can also specify an OpenSSL::SSL::SSLContext by the :SSLContext
  # config option.  If the :SSLContext config option is specified, it's
  # used as-is and the other :SSL* config options are ignored.  This is
  # useful to use features that aren't covered by the :SSL* config
  # options:
  #
  #   require 'drb/ssl'
  #   ctx = OpenSSL::SSL::SSLContext.new
  #   ctx.add_certificate(cert, key)
  #   ctx.groups = "X25519MLKEM768:X25519"
  #   DRb.start_service('drbssl://localhost:0', front, SSLContext: ctx)
  #
  # === Rotating certificate material without restarting
  #
  # A running server can switch the certificate material used for new TLS
  # handshakes.  Connections that already completed their handshake keep the
  # context they negotiated with and can finish normally; only subsequent
  # handshakes use the new material.
  #
  # Either point the server at PEM files and replace them:
  #
  #   DRb.start_service('drbssl://localhost:0', front,
  #                     SSLCertificateFile: 'server.crt',
  #                     SSLPrivateKeyFile: 'server.key')
  #   # ... later, after atomically replacing both files:
  #   DRb.reload_ssl!   # or DRb.current_server.reload_ssl!
  #
  # or install already parsed material explicitly:
  #
  #   DRb.reload_ssl!(certificate: new_cert, private_key: new_key)
  #
  # or update the live configuration and reload:
  #
  #   DRb.config[:SSLCertificate] = new_cert
  #   DRb.config[:SSLPrivateKey]  = new_key
  #   DRb.reload_ssl!
  #
  # Each new handshake also re-checks the configured material, so replacing
  # the files (or swapping the :SSLContext object) is enough even without an
  # explicit reload.  The check is a file metadata comparison in steady state.
  #
  # Every effective context gets its own session cache and a
  # +session_id_context+ derived from its certificate, so a session ticket or
  # session ID minted for a retired certificate cannot be resumed against the
  # new one.  When a context is retired its session cache is flushed and the
  # reference is dropped; the PEM files are read with File.binread and are
  # never kept open, so rotation does not consume idle file descriptors.
  class DRbSSLSocket < DRbTCPSocket

    # Raised when replacement certificate material is incomplete, malformed,
    # or does not match its private key.  The previously effective material
    # remains in use.
    class CertificateError < DRbError; end

    # BasicSSLConfig uses the given OpenSSL::SSL::SSLContext as-is for
    # establishing a DRbSSLSocket connection.
    #
    # This is used when the :SSLContext config option is specified.  An
    # instance of this config can also be passed to DRbSSLSocket.new,
    # DRbSSLSocket.open and DRbSSLSocket.open_server
    class BasicSSLConfig
      # Create a new DRb::DRbSSLSocket::BasicSSLConfig instance.
      #
      # +config+ is a Hash.  +ssl_ctx+ is an OpenSSL::SSL::SSLContext
      # used for connections.  When +ssl_ctx+ is nil, the context is taken
      # from <code>config[:SSLContext]</code>.
      def initialize(config, ssl_ctx = nil)
        @config    = config
        @source    = ssl_ctx || config[:SSLContext]
        @ssl_ctx   = @source
        @generation = 0
        @generations = ObjectSpace::WeakMap.new
        @handshakes = []
        @mutex     = Thread::Mutex.new
        note_context(@ssl_ctx) if @ssl_ctx
      end

      # A convenience method to access the values like a Hash
      def [](key)
        @config[key]
      end

      # The context currently used for new handshakes.
      def current_context
        wanted = @config[:SSLContext] || @source
        return @ssl_ctx if wanted.equal?(@ssl_ctx)

        @mutex.synchronize do
          return @ssl_ctx if wanted.equal?(@ssl_ctx)
          install_context(wanted)
        end
      end

      # The generation number of the current context.  It is incremented
      # whenever the material used for new handshakes changes.
      def generation
        @mutex.synchronize { @generation }
      end

      # The certificate presented by the current generation, if known.
      def certificate
        current_context&.cert
      end

      # Generation number that +ctx+ was installed as, or nil when +ctx+
      # was supplied by the caller and never installed by this config.
      def generation_for(ctx)
        return nil unless ctx
        @mutex.synchronize { @generations[ctx] }
      end

      # Records of handshakes accepted or initiated through this config.
      # Each entry has +:time+, +:direction+ (:server or :client),
      # +:generation+, +:serial+ (presented certificate serial or nil),
      # +:reused+ and +:ssl_version+.  Only the most recent
      # MAX_HANDSHAKE_RECORDS are kept.
      def handshakes
        @mutex.synchronize { @handshakes.dup }
      end

      MAX_HANDSHAKE_RECORDS = 256

      def record_handshake(direction, ssl, ctx = nil)
        cert = (ssl.cert rescue nil)
        generation = generation_for(ctx || ssl.context)
        entry = {
          :time => Time.now,
          :direction => direction,
          :generation => generation,
          :serial => certificate_serial(cert),
          :reused => (ssl.session_reused? rescue false),
          :ssl_version => (ssl.ssl_version rescue nil),
        }
        @mutex.synchronize do
          @handshakes << entry
          @handshakes.shift while @handshakes.size > MAX_HANDSHAKE_RECORDS
        end
        entry
      end

      # Switch to +ssl_ctx+ for new handshakes.  Handshakes that already
      # completed keep their own context.  Raises DRb::DRbError when this
      # config has no replaceable context.
      #
      # This config uses the caller's context as-is, so certificate material
      # cannot be replaced through it; pass a new +ssl_ctx+ (or update
      # <code>config[:SSLContext]</code>) instead.
      def reload_ssl!(ssl_ctx = nil, **options)
        unless options.empty?
          raise DRbError, 'certificate material is owned by the caller-supplied SSLContext'
        end
        replacement = ssl_ctx || @config[:SSLContext]
        raise DRbError, 'no SSLContext to reload' unless replacement
        @mutex.synchronize do
          @config[:SSLContext] = replacement if @config.key?(:SSLContext)
          install_context(replacement)
        end
      end

      # Connect to IO +tcp+, with context of the current certificate
      # configuration
      def connect(tcp)
        ctx = current_context
        ssl = ::OpenSSL::SSL::SSLSocket.new(tcp, ctx)
        ssl.sync = true
        ssl.connect
        record_handshake(:client, ssl, ctx)
        ssl
      end

      # Accept connection to IO +tcp+, with context of the current certificate
      # configuration
      def accept(tcp)
        ctx = current_context
        ssl = ::OpenSSL::SSL::SSLSocket.new(tcp, ctx)
        ssl.sync = true
        ssl.accept
        record_handshake(:server, ssl, ctx)
        ssl
      end

      # Does nothing.  The certificate must be set in +ssl_ctx+.
      def setup_certificate
      end

      # Does nothing.  +ssl_ctx+ is used as-is.
      def setup_ssl_context
        @mutex.synchronize do
          @source = @config[:SSLContext] if @config[:SSLContext]
          install_context(@source) if @source && !@source.equal?(@ssl_ctx)
        end
      end

      private

      def certificate_serial(cert)
        cert && cert.serial.to_i
      end

      def note_context(ctx)
        return ctx unless ctx
        @generation += 1
        @generations[ctx] = @generation
        ctx
      end

      def install_context(ctx)
        old = @ssl_ctx
        @source = ctx
        @ssl_ctx = note_context(ctx)
        retire_context(old) if old && !old.equal?(ctx)
        @ssl_ctx
      end

      # Drop cached sessions for a retired context so tickets or session IDs
      # minted under it cannot be reused.  Established connections hold
      # their own reference and are unaffected.
      def retire_context(ctx)
        ctx.flush_sessions
      rescue Exception
        # A context owned by the caller may not support flushing; it is
        # still dropped by this config.
        nil
      end
    end

    # SSLConfig handles the needed SSL information for establishing a
    # DRbSSLSocket connection, including generating the X509 / RSA pair.
    #
    # An instance of this config can be passed to DRbSSLSocket.new,
    # DRbSSLSocket.open and DRbSSLSocket.open_server
    #
    # See DRb::DRbSSLSocket::SSLConfig.new for more details
    class SSLConfig < BasicSSLConfig

      # Default values for a SSLConfig instance.
      #
      # See DRb::DRbSSLSocket::SSLConfig.new for more details
      DEFAULT = {
        :SSLCertificate       => nil,
        :SSLPrivateKey        => nil,
        :SSLCertificateFile   => nil,
        :SSLPrivateKeyFile    => nil,
        :SSLClientCA          => nil,
        :SSLCACertificatePath => nil,
        :SSLCACertificateFile => nil,
        :SSLTmpDhCallback     => nil,
        :SSLVerifyMode        => ::OpenSSL::SSL::VERIFY_NONE,
        :SSLVerifyDepth       => nil,
        :SSLVerifyCallback    => nil,   # custom verification
        :SSLCertificateStore  => nil,
        # Must specify if you use auto generated certificate.
        :SSLCertName          => nil,   # e.g. [["CN","fqdn.example.com"]]
        :SSLCertComment       => "Generated by Ruby/OpenSSL"
      }

      # Create a new DRb::DRbSSLSocket::SSLConfig instance
      #
      # The DRb::DRbSSLSocket will take either a +config+ Hash or an instance
      # of SSLConfig, and will setup the certificate for its session for the
      # configuration. If want it to generate a generic certificate, the bare
      # minimum is to provide the :SSLCertName
      #
      # === Config options
      #
      # From +config+ Hash:
      #
      # :SSLCertificate ::
      #   An instance of OpenSSL::X509::Certificate.  If this is not provided,
      #   then a generic X509 is generated, with a correspond :SSLPrivateKey
      #
      # :SSLPrivateKey ::
      #   A private key instance, like OpenSSL::PKey::RSA.  This key must be
      #   the key that signed the :SSLCertificate
      #
      # :SSLCertificateFile ::
      #   Path to a PEM encoded certificate, or Array of paths whose
      #   certificates are chained.  The file is re-read for new handshakes
      #   when its metadata changes, so it can be replaced while the
      #   server keeps running.  It is never held open.
      #
      # :SSLPrivateKeyFile ::
      #   Path to a PEM encoded private key matching :SSLCertificateFile.
      #   Like the certificate file it is re-read when it changes and is
      #   never held open.
      #
      # :SSLClientCA ::
      #   An OpenSSL::X509::Certificate, or Array of certificates that will
      #   used as ClientCAs in the SSL Context
      #
      # :SSLCACertificatePath ::
      #   A path to the directory of CA certificates.  The certificates must
      #   be in PEM format.
      #
      # :SSLCACertificateFile ::
      #   A path to a CA certificate file, in PEM format.
      #
      # :SSLTmpDhCallback ::
      #   A DH callback. See OpenSSL::SSL::SSLContext.tmp_dh_callback
      #
      # :SSLMinVersion ::
      #   This is the minimum SSL version to allow.  See
      #   OpenSSL::SSL::SSLContext#min_version=.
      #
      # :SSLMaxVersion ::
      #   This is the maximum SSL version to allow.  See
      #   OpenSSL::SSL::SSLContext#max_version=.
      #
      # :SSLVerifyMode ::
      #   This is the SSL verification mode.  See OpenSSL::SSL::VERIFY_* for
      #   available modes.  The default is OpenSSL::SSL::VERIFY_NONE
      #
      # :SSLVerifyDepth ::
      #   Number of CA certificates to walk, when verifying a certificate
      #   chain.
      #
      # :SSLVerifyCallback ::
      #   A callback to be used for additional verification.  See
      #   OpenSSL::SSL::SSLContext.verify_callback
      #
      # :SSLCertificateStore ::
      #   A OpenSSL::X509::Store used for verification of certificates
      #
      # :SSLCertName ::
      #   Issuer name for the certificate.  This is required when generating
      #   the certificate (if :SSLCertificate and :SSLPrivateKey were not
      #   given).  The value of this is to be an Array of pairs:
      #
      #     [["C", "Raleigh"], ["ST","North Carolina"],
      #      ["CN","fqdn.example.com"]]
      #
      #   See also OpenSSL::X509::Name
      #
      # :SSLCertComment ::
      #   A comment to be used for generating the certificate.  The default is
      #   "Generated by Ruby/OpenSSL"
      #
      #
      # === Example
      #
      # These values can be added after the fact, like a Hash.
      #
      #   require 'drb/ssl'
      #   c = DRb::DRbSSLSocket::SSLConfig.new {}
      #   c[:SSLCertificate] =
      #     OpenSSL::X509::Certificate.new(File.read('mycert.crt'))
      #   c[:SSLPrivateKey] = OpenSSL::PKey::RSA.new(File.read('mycert.key'))
      #   c[:SSLVerifyMode] = OpenSSL::SSL::VERIFY_PEER
      #   c[:SSLCACertificatePath] = "/etc/ssl/certs/"
      #   c.setup_certificate
      #
      # or
      #
      #   require 'drb/ssl'
      #   c = DRb::DRbSSLSocket::SSLConfig.new({
      #           :SSLCertName => [["CN" => DRb::DRbSSLSocket.getservername]]
      #           })
      #   c.setup_certificate
      #
      def initialize(config)
        super(config, nil)
        @cert    = config[:SSLCertificate]
        @pkey    = config[:SSLPrivateKey]
        @files   = certificate_files
        @file_stamp = files_stamp(@files)
        @context  = nil
        @mutex = Thread::Mutex.new
      end

      # A convenience method to access the values like a Hash
      def [](key);
        super || DEFAULT[key]
      end

      # Connect to IO +tcp+, with context of the current certificate
      # configuration
      def connect(tcp)
        ctx = current_context
        ssl = ::OpenSSL::SSL::SSLSocket.new(tcp, ctx)
        ssl.sync = true
        ssl.connect
        record_handshake(:client, ssl, ctx)
        ssl
      end

      # Accept connection to IO +tcp+, with context of the current certificate
      # configuration
      def accept(tcp)
        ctx = current_context
        ssl = ::OpenSSL::SSL::SSLSocket.new(tcp, ctx)
        ssl.sync = true
        ssl.accept
        record_handshake(:server, ssl, ctx)
        ssl
      end

      # The context currently used for new handshakes.  When certificate
      # material comes from files, they are stat'ed first and re-read only
      # when their metadata changed.
      def current_context
        ctx = @context
        return ctx if ctx && !files_changed?
        @mutex.synchronize do
          return @context if @context && !files_changed?
          build_current_context
        end
      end

      # The certificate presented by the current generation, if known.
      def certificate
        current_context&.cert
      end

      # Reload certificate material for new handshakes.
      #
      # With no argument the current configuration is re-read from its
      # files (or the :SSLContext / :SSLCertificate options).  +certificate+,
      # +private_key+ and +certificate_file+ / +private_key_file+ may be
      # given explicitly and are stored in the configuration before the new
      # context is built.
      #
      # The new material is validated first (parsed, matching key, usable by
      # OpenSSL) and the previously effective context stays in place when it
      # is not.  Established connections are not touched.
      def reload_ssl!(ssl_ctx = nil, certificate: nil, private_key: nil,
                      certificate_file: nil, private_key_file: nil)
        @mutex.synchronize do
          if certificate_file || private_key_file
            # File-backed material replaces any parsed pair.
            @config[:SSLCertificate]     = nil
            @config[:SSLPrivateKey]      = nil
            @config[:SSLCertificateFile] = certificate_file if certificate_file
            @config[:SSLPrivateKeyFile]  = private_key_file if private_key_file
            @cert = nil
            @pkey = nil
            @files = certificate_files
            return install_files(reload: true)
          end

          if certificate || private_key
            @config[:SSLCertificate] = certificate if certificate
            @config[:SSLPrivateKey]  = private_key if private_key
            @config[:SSLCertificateFile] = nil
            @config[:SSLPrivateKeyFile]  = nil
            @files = certificate_files
            @cert = @config[:SSLCertificate]
            @pkey = load_private_key(@config[:SSLPrivateKey])
            validate_key(@cert, @pkey)
            return install_context(nil)
          end

          if ssl_ctx
            install_context(ssl_ctx)
            return @context
          end

          if @config[:SSLContext]
            install_external_context(@config[:SSLContext])
            return @context
          end

          # Pick up direct changes to the server's configuration hash.
          @files = certificate_files
          if @files.any?
            return install_files(reload: true)
          end

          @cert = @config[:SSLCertificate]
          @pkey = load_private_key(@config[:SSLPrivateKey])
          validate_key(@cert, @pkey)
          install_context(nil)
        end
      end

      # Ensures that :SSLCertificate and :SSLPrivateKey have been provided
      # or that a new certificate is generated with the other parameters
      # provided.
      def setup_certificate
        if @files.any?
          load_files
          return
        end

        if @cert && @pkey
          @pkey = load_private_key(@pkey)
          validate_key(@cert, @pkey)
          return
        end

        rsa = OpenSSL::PKey::RSA.new(2048)

        cert = OpenSSL::X509::Certificate.new
        cert.version = 2 # This means v3
        cert.serial = 0
        name = OpenSSL::X509::Name.new(self[:SSLCertName])
        cert.subject = name
        cert.issuer = name
        cert.not_before = Time.now
        cert.not_after = Time.now + (365*24*60*60)
        cert.public_key = rsa.public_key

        ef = OpenSSL::X509::ExtensionFactory.new(nil,cert)
        cert.extensions = [
          ef.create_extension("basicConstraints","CA:FALSE"),
          ef.create_extension("subjectKeyIdentifier", "hash") ]
        ef.issuer_certificate = cert
        cert.add_extension(ef.create_extension("authorityKeyIdentifier",
                                               "keyid:always,issuer:always"))
        if comment = self[:SSLCertComment]
          cert.add_extension(ef.create_extension("nsComment", comment))
        end
        cert.sign(rsa, "SHA256")

        @cert = cert
        @pkey = rsa
      end

      # Establish the OpenSSL::SSL::SSLContext with the configuration
      # parameters provided.
      def setup_ssl_context
        @mutex.synchronize do
          return @context if @context
          install_context(nil)
        end
      end

      private

      def certificate_serial(cert)
        cert && cert.serial.to_i
      end

      def build_current_context
        if @files.empty?
          @context = build_context(@cert, @pkey)
        else
          begin
            install_files
          rescue CertificateError
            # A bad replacement is ignored automatically; the last good
            # material keeps serving new handshakes.  Use #reload_ssl! to
            # surface the error.
            raise unless @context
          end
        end
        @context
      end

      def files_changed?
        return false if @files.empty?
        files_stamp(@files) != @file_stamp
      end

      def certificate_files
        return [] if @config[:SSLContext] || @config[:SSLCertificate]
        certs = Array(@config[:SSLCertificateFile]).compact
        key = @config[:SSLPrivateKeyFile]
        certs << key if key
        certs
      end

      def files_stamp(paths)
        paths.map {|path| file_stamp(path) }
      end

      def file_stamp(path)
        st = File.stat(path)
        [path, st.ino, st.size, st.mtime.to_f, st.mtime.nsec, st.ctime.to_f, st.ctime.nsec]
      rescue SystemCallError
        [path]
      end

      # Parse a PEM file pair at most once per file stamp.  Parsing an RSA
      # key and a certificate is relatively expensive compared to a stat,
      # and clients build a new SSLConfig for each outgoing connection.
      # Only the few most recent pairs are kept; retired material is dropped
      # as soon as it falls out of that window.
      PARSE_CACHE = {}
      PARSE_CACHE_MUTEX = Thread::Mutex.new
      PARSE_CACHE_LIMIT = 4

      def self.parse_pair(cert_paths, key_path, stamp)
        key = [cert_paths, key_path, stamp]
        cached = PARSE_CACHE_MUTEX.synchronize { PARSE_CACHE[key] }
        if cached
          return [cached[0], cached[1]]
        end
        cert_pem = cert_paths.map {|path| File.binread(path) }.join("\n")
        key_pem  = File.binread(key_path)
        cert = OpenSSL::X509::Certificate.new(cert_pem)
        pkey = OpenSSL::PKey.read(key_pem)
        raise CertificateError, 'private key is public' if pkey.respond_to?(:private?) && !pkey.private?
        unless cert.check_private_key(pkey)
          raise CertificateError, 'certificate and private key do not match'
        end
        PARSE_CACHE_MUTEX.synchronize do
          PARSE_CACHE.shift while PARSE_CACHE.size >= PARSE_CACHE_LIMIT
          PARSE_CACHE[key] = [cert, pkey]
        end
        [cert, pkey]
      end

      def install_files(reload: false)
        old_cert = @cert
        old_pkey = @pkey
        begin
          load_files
          @file_stamp = files_stamp(@files)
          install_context(nil)
        rescue Exception
          # Keep the previously effective material on any failure, and stop
          # re-reading the same rejected files on every handshake; a later
          # file change triggers another attempt.
          @file_stamp = files_stamp(@files)
          @cert = old_cert
          @pkey = old_pkey
          raise
        end
        @context
      end

      def install_context(ctx)
        if ctx
          # An explicitly supplied context is used as-is.
          @source = ctx
          new_ctx = ctx
        else
          new_ctx = build_context(@cert, @pkey)
        end
        old = @context
        @context = new_ctx
        @ssl_ctx = new_ctx
        note_context(new_ctx)
        retire_check(old, new_ctx)
        @context
      end

      def install_external_context(ctx)
        old = @context
        @context = ctx
        @ssl_ctx = ctx
        note_context(ctx)
        retire_check(old, ctx)
        @context
      end

      def retire_check(old, new_ctx)
        return unless old && !old.equal?(new_ctx)
        begin
          old.flush_sessions
        rescue Exception
          nil
        end
      end

      # Build a context that has its own session cache and a
      # session_id_context derived from the certificate.  This stops
      # sessions minted for older material from being resumed against it.
      def build_context(cert, pkey)
        ctx = ::OpenSSL::SSL::SSLContext.new
        ctx.cert            = cert
        ctx.key             = pkey
        ctx.min_version     = self[:SSLMinVersion]
        ctx.max_version     = self[:SSLMaxVersion]
        ctx.client_ca       = self[:SSLClientCA]
        ctx.ca_path         = self[:SSLCACertificatePath]
        ctx.ca_file         = self[:SSLCACertificateFile]
        ctx.tmp_dh_callback = self[:SSLTmpDhCallback]
        ctx.verify_mode     = self[:SSLVerifyMode]
        ctx.verify_depth    = self[:SSLVerifyDepth]
        ctx.verify_callback = self[:SSLVerifyCallback]
        ctx.cert_store      = self[:SSLCertificateStore]
        ctx.session_id_context = session_id_context_for(cert)
        ctx
      end

      def session_id_context_for(cert)
        return nil unless cert
        OpenSSL::Digest::SHA256.digest("drb-ssl:#{cert.to_der}")[0, 32]
      end

      def load_files
        paths = Array(@config[:SSLCertificateFile]).compact
        raise CertificateError, 'SSLCertificateFile is required' if paths.empty?
        key_path = @config[:SSLPrivateKeyFile]
        raise CertificateError, 'SSLPrivateKeyFile is required' if key_path.nil?
        @cert, @pkey = self.class.parse_pair(paths, key_path, files_stamp(@files))
      rescue CertificateError
        raise
      rescue OpenSSL::OpenSSLError, SystemCallError, ArgumentError => e
        raise CertificateError, "cannot load certificate material: #{e.message}"
      end

      def load_private_key(pkey)
        case pkey
        when OpenSSL::PKey::PKey
          pkey.respond_to?(:private?) && !pkey.private? ? raise(CertificateError, 'private key is public') : pkey
        when nil
          raise CertificateError, 'SSLPrivateKey is required'
        else
          key = OpenSSL::PKey.read(pkey.to_s)
          if key.respond_to?(:private?) && !key.private?
            raise CertificateError, 'private key is public'
          end
          key
        end
      end

      def validate_key(cert, pkey)
        raise CertificateError, 'SSLCertificate is required' unless cert
        raise CertificateError, 'SSLPrivateKey is required' unless pkey
        unless cert.check_private_key(pkey)
          raise CertificateError, 'certificate and private key do not match'
        end
        true
      end
    end

    def self.ensure_ssl_config(config)
      return config if config.is_a?(BasicSSLConfig)

      if ssl_ctx = config[:SSLContext]
        BasicSSLConfig.new(config, ssl_ctx)
      else
        SSLConfig.new(config)
      end
    end
    private_class_method :ensure_ssl_config

    # Parse the dRuby +uri+ for an SSL connection.
    #
    # Expects drbssl://...
    #
    # Raises DRbBadScheme or DRbBadURI if +uri+ is not matching or malformed
    def self.parse_uri(uri) # :nodoc:
      if /\Adrbssl:\/\/(.*?):(\d+)(\?(.*))?\z/ =~ uri
        host = $1
        port = $2.to_i
        option = $4
        [host, port, option]
      else
        raise(DRbBadScheme, uri) unless uri.start_with?('drbssl:')
        raise(DRbBadURI, 'can\'t parse uri:' + uri)
      end
    end

    # Return an DRb::DRbSSLSocket instance as a client-side connection,
    # with the SSL connected.  This is called from DRb::start_service or while
    # connecting to a remote object:
    #
    #   DRb.start_service 'drbssl://localhost:0', front, config
    #
    # +uri+ is the URI we are connected to,
    # <code>'drbssl://localhost:0'</code> above, +config+ is our
    # configuration.  Either a Hash, DRb::DRbSSLSocket::BasicSSLConfig or
    # DRb::DRbSSLSocket::SSLConfig
    def self.open(uri, config)
      host, port, = parse_uri(uri)
      soc = TCPSocket.open(host, port)
      ssl_conf = ensure_ssl_config(config)
      ssl_conf.setup_ssl_context
      ssl = ssl_conf.connect(soc)
      self.new(uri, ssl, ssl_conf, true)
    end

    # Returns a DRb::DRbSSLSocket instance as a server-side connection, with
    # the SSL connected.  This is called from DRb::start_service or while
    # connecting to a remote object:
    #
    #   DRb.start_service 'drbssl://localhost:0', front, config
    #
    # +uri+ is the URI we are connected to,
    # <code>'drbssl://localhost:0'</code> above, +config+ is our
    # configuration.  Either a Hash, DRb::DRbSSLSocket::BasicSSLConfig or
    # DRb::DRbSSLSocket::SSLConfig
    def self.open_server(uri, config)
      uri = 'drbssl://:0' unless uri
      host, port, = parse_uri(uri)
      if host.size == 0
        host = getservername
        soc = open_server_inaddr_any(host, port)
      else
        soc = TCPServer.open(host, port)
      end
      port = soc.addr[1] if port == 0
      @uri = "drbssl://#{host}:#{port}"

      ssl_conf = ensure_ssl_config(config)
      ssl_conf.setup_certificate
      ssl_conf.setup_ssl_context
      self.new(@uri, soc, ssl_conf, false)
    end

    # This is a convenience method to parse +uri+ and separate out any
    # additional options appended in the +uri+.
    #
    # Returns an option-less uri and the option => [uri,option]
    #
    # The +config+ is completely unused, so passing nil is sufficient.
    def self.uri_option(uri, config) # :nodoc:
      host, port, option = parse_uri(uri)
      return "drbssl://#{host}:#{port}", option
    end

    # Create a DRb::DRbSSLSocket instance.
    #
    # +uri+ is the URI we are connected to.
    # +soc+ is the tcp socket we are bound to.
    # +config+ is our configuration.  Either a Hash, BasicSSLConfig or
    # SSLConfig
    # +is_established+ is a boolean of whether +soc+ is currently established
    #
    # This is called automatically based on the DRb protocol.
    def initialize(uri, soc, config, is_established)
      @ssl = is_established ? soc : nil
      super(uri, soc.to_io, config)
    end

    # Returns the SSL stream
    def stream; @ssl; end # :nodoc:

    # The certificate this connection negotiated with, or nil.
    def certificate
      @ssl&.cert
    end

    # The generation of the certificate material this connection's handshake
    # used, as reported by the config that established it.
    def generation
      @config.generation_for(@ssl&.context || @config.current_context)
    end

    # True when the handshake was a resumed session.
    def session_reused?
      @ssl ? @ssl.session_reused? : false
    end

    # Delegates to the SSL config.  Only meaningful on a listener instance
    # returned by DRbSSLSocket.open_server.
    def reload_ssl!(ssl_ctx = nil, **options)
      @config.reload_ssl!(ssl_ctx, **options)
    end

    def handshakes
      @config.handshakes
    end

    def certificate
      @config.certificate
    end

    def current_context
      @config.current_context
    end

    def generation_for(ctx)
      @config.generation_for(ctx)
    end

    # Closes the SSL stream before closing the dRuby connection.
    def close # :nodoc:
      if @ssl
        @ssl.close
        @ssl = nil
      end
      super
    end

    def accept # :nodoc:
      begin
      while true
        soc = accept_or_shutdown
        return nil unless soc
        break if (@acl ? @acl.allow_socket?(soc) : true)
        soc.close
      end
      begin
        ssl = @config.accept(soc)
      rescue Exception
        soc.close
        raise
      end
      self.class.new(uri, ssl, @config, true)
      rescue OpenSSL::SSL::SSLError
        # The failed attempt is done; keep listening for new connections.
        # The next handshake uses whatever material is current then.
        warn("#{$!.message} (#{$!.class})", uplevel: 0) if @config[:verbose]
        retry
      end
    end
  end

  DRbProtocol.add_protocol(DRbSSLSocket)
end
