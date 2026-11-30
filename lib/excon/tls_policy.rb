# frozen_string_literal: true

module Excon
  # Identifies the TLS verification policy a request would use, so a
  # connection can keep socket reuse inside one policy. Only a digest of the
  # effective settings is kept; certificate and key material is never stored.
  #
  # The identity covers the options that change what a handshake verifies,
  # not just their names: CA files and client credentials are fingerprinted
  # by content, so rotating the material at the same path starts a new
  # identity. Options that Excon cannot inspect (an already built
  # OpenSSL::X509::Store whose contents are changed in place, or a callback
  # that reads rotating state) should be paired with :tls_policy, which
  # callers change (or bump) when that state changes.
  module TLSPolicy
    # path -> [stat key, digest]. A file is hashed when it is first seen and
    # whenever its stat (device, inode, size, mtime or ctime) changes, so
    # replacing or rewriting rotated material yields a new identity without
    # re-reading unchanged bundles on every request.
    @file_digests = {}
    @file_digests_mutex = Mutex.new

    class << self
      # Whether a datum asks for TLS at all.
      def supported?(datum)
        Array(datum[:ssl_uri_schemes]).include?(datum[:scheme])
      end

      # Whether a datum uses policy-scoped reuse. Set :tls_policy_reuse to
      # false to restore address-only reuse for a request.
      def reuse?(datum)
        datum[:tls_policy_reuse] != false
      end

      # A digest of the effective TLS verification policy, or nil when the
      # datum does not use TLS. Equal digests mean every setting that can
      # affect the handshake is the same, so a socket made under one may be
      # reused for the other. An explicit :tls_policy value partitions the
      # identity further, as a caller-controlled generation.
      def identity(datum)
        return nil unless supported?(datum)

        parts = []
        verify = !!datum[:ssl_verify_peer]
        parts << "verify=#{verify}"

        if verify
          ca_file = datum[:ssl_ca_file] || ENV['SSL_CERT_FILE']
          ca_path = datum[:ssl_ca_path] || ENV['SSL_CERT_DIR']
          store = datum[:ssl_cert_store]
          parts << "ca_file=#{file_identity(ca_file)}"
          parts << "ca_path=#{directory_identity(ca_path)}"
          parts << "store=#{store_identity(store)}"
          parts << "callback=#{callback_identity(datum[:ssl_verify_callback])}"
          # The bundled CAs are the effective trust store when none is given.
          if ca_file.nil? && ca_path.nil? && store.nil?
            parts << "default_ca=#{file_identity(Excon::DEFAULT_CA_FILE)}"
          end
          parts << "peer_host=#{datum[:ssl_verify_peer_host]}"
          parts << "hostname=#{datum[:ssl_verify_hostname]}"
        end

        parts.concat(client_material(datum))
        parts << "ciphers=#{datum[:ciphers]}"
        parts << "version=#{datum[:ssl_version]}"
        parts << "min_version=#{datum[:ssl_min_version]}"
        parts << "max_version=#{datum[:ssl_max_version]}"
        parts << "security_level=#{datum[:ssl_security_level]}"
        parts << "ignore_unexpected_eof=#{datum[:ignore_unexpected_eof]}"
        parts << "policy=#{datum[:tls_policy]}"

        Digest::SHA256.hexdigest(parts.map { |part| framed(part) }.join)
      end

      # A digest of a file's bytes, following the same fallbacks the SSL
      # socket uses. A missing or unreadable file still has a stable identity
      # so the eventual handshake fails on the same policy. The stat cache
      # makes repeated lookups cheap; replacing or rewriting the material
      # (which changes its inode, size, mtime or ctime) re-reads it, so a
      # rotation at the same path yields a new identity.
      def file_identity(path)
        return 'nil' if path.nil?

        path = path.to_s
        stat = File.stat(path)
        key = [stat.dev, stat.ino, stat.size, stat.mtime.to_r, stat.ctime.to_r]
        @file_digests_mutex.synchronize do
          cached = @file_digests[path]
          unless cached && cached[0] == key
            digest = Digest::SHA256.hexdigest(File.binread(path))
            cached = @file_digests[path] = [key, digest]
          end
          cached[1]
        end
      rescue SystemCallError, IOError
        "unreadable:#{path}"
      end

      private

      # File content and key material go in as digests, so the identity never
      # carries the material itself.
      def content_identity(value)
        return 'nil' if value.nil?

        "sha256:#{Digest::SHA256.hexdigest(value.to_s)}"
      end

      def client_material(datum)
        cert = if (data = datum[:client_cert_data])
                 content_identity(data)
               elsif (path = datum[:client_cert])
                 file_identity(path)
               elsif (path = datum[:certificate_path])
                 file_identity(path)
               elsif (data = datum[:certificate])
                 content_identity(data)
               end

        key = if (data = datum[:client_key_data])
                content_identity(data)
              elsif (path = datum[:client_key])
                file_identity(path)
              elsif (path = datum[:private_key_path])
                file_identity(path)
              elsif (data = datum[:private_key])
                content_identity(data)
              end

        chain = if (data = datum[:client_chain_data])
                  content_identity(data)
                elsif (path = datum[:client_chain])
                  file_identity(path)
                end

        pass = datum[:client_key_pass] || datum[:private_key_pass]

        [
          "client_cert=#{cert}",
          "client_key=#{key}",
          "client_chain=#{chain}",
          "client_key_pass=#{content_identity(pass)}"
        ]
      end

      # Directories (ssl_ca_path) are identified by their entries and each
      # file's stat data. Rotating a file by replacing it changes the stat.
      def directory_identity(path)
        return 'nil' if path.nil?

        entries = Dir.children(path.to_s).sort.map do |name|
          full = File.join(path.to_s, name)
          stat = File.stat(full)
          "#{name}:#{stat.mtime.to_r}:#{stat.size}:#{stat.ino}"
        end
        Digest::SHA256.hexdigest(entries.join("\0"))
      rescue SystemCallError, IOError
        "unreadable:#{path}"
      end

      def store_identity(store)
        return 'nil' if store.nil?

        chain = if store.respond_to?(:chain)
                  begin
                    Array(store.chain).map do |cert|
                      cert.respond_to?(:to_der) ? Digest::SHA256.hexdigest(cert.to_der) : cert.inspect
                    end
                  rescue StandardError
                    []
                  end
                else
                  []
                end
        "object:#{store.class.name}:#{store.object_id}:#{chain.join(',')}"
      end

      def callback_identity(callback)
        return 'nil' if callback.nil?

        "object:#{callback.class.name}:#{callback.object_id}"
      end

      # Length-prefixes each part so concatenation cannot collide.
      def framed(part)
        value = part.nil? ? '' : part.to_s
        "#{value.bytesize}:#{value}"
      end
    end
  end
end
