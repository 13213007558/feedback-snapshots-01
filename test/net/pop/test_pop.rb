# frozen_string_literal: true
require 'net/pop'
require 'test/unit'
require 'digest/md5'

class TestPOP < Test::Unit::TestCase
  FIXTURE_DIR = File.expand_path("fixtures", __dir__)

  def setup
    @users = {'user' => 'pass' }
    @ok_user = 'user'
    @stamp_base = "#{$$}.#{Time.now.to_i}@localhost"
  end

  def test_pop_auth_ok
    pop_test(false) do |pop|
      assert_instance_of Net::POP3, pop
      assert_nothing_raised do
        pop.start(@ok_user, @users[@ok_user])
      end
    end
  end

  def test_pop_auth_ng
    pop_test(false) do |pop|
      assert_instance_of Net::POP3, pop
      assert_raise Net::POPAuthenticationError do
        pop.start(@ok_user, 'bad password')
      end
    end
  end

  def test_apop_ok
    pop_test(@stamp_base) do |pop|
      assert_instance_of Net::APOP, pop
      assert_nothing_raised do
        pop.start(@ok_user, @users[@ok_user])
      end
    end
  end

  def test_apop_ng
    pop_test(@stamp_base) do |pop|
      assert_instance_of Net::APOP, pop
      assert_raise Net::POPAuthenticationError do
        pop.start(@ok_user, 'bad password')
      end
    end
  end

  def test_apop_invalid
    pop_test("\x80"+@stamp_base) do |pop|
      assert_instance_of Net::APOP, pop
      assert_raise Net::POPAuthenticationError do
        pop.start(@ok_user, @users[@ok_user])
      end
    end
  end

  def test_apop_invalid_at
    pop_test(@stamp_base.sub('@', '.')) do |pop|
      assert_instance_of Net::APOP, pop
      assert_raise Net::POPAuthenticationError do
        pop.start(@ok_user, @users[@ok_user])
      end
    end
  end

  def test_pop_user_crlf_injection
    pop_test(false) do |pop|
      assert_raise ArgumentError do
        pop.start("user\r\nDELE 1", @users[@ok_user])
      end
    end
  end

  def test_pop_pass_crlf_injection
    pop_test(false) do |pop|
      assert_raise ArgumentError do
        pop.start(@ok_user, "pass\r\nDELE 1")
      end
    end
  end

  def test_apop_crlf_injection
    pop_test(@stamp_base) do |pop|
      assert_raise ArgumentError do
        pop.start("user\r\nDELE 1", @users[@ok_user])
      end
    end
  end

  def test_tls_identity_match_then_login
    run_tls_case("localhost", "localhost.test") do |pop|
      pop.start(@ok_user, @users[@ok_user])
      assert_equal :authenticated, pop.connection_state
      assert_true pop.tls_connected?
      assert_true pop.tls_verified?
      assert_nil pop.last_error
      pop.finish
    end
    assert_equal [:handshake_complete, "USER user", "PASS pass", "QUIT"],
                 tls_commands
  end

  def test_tls_identity_mismatch_before_login
    run_tls_case("archive", "localhost.test") do |pop|
      error = assert_raise(Net::POPTLSVerificationError) do
        pop.start(@ok_user, @users[@ok_user])
      end
      assert_equal :tls_connected, pop.connection_state
      assert_true pop.tls_connected?
      assert_false pop.tls_verified?
      assert_equal Net::POPTLSVerificationError, pop.last_error.class
      assert_kind_of OpenSSL::SSL::SSLError, error.cause
      assert_equal [], authentication_commands
    end
    assert_equal [:handshake_complete], @tls_commands.select { |c| c == :handshake_complete }
  end

  def test_tls_handshake_stalled_before_login
    run_tls_case("localhost", "localhost.test", handshake_delay: 1.0) do |pop|
      pop.open_timeout = 0.2
      error = assert_raise(Net::OpenTimeout) do
        pop.start(@ok_user, @users[@ok_user])
      end
      assert_equal :tls_handshake, pop.connection_state
      assert_false pop.tls_connected?
      assert_false pop.tls_verified?
      assert_equal Net::OpenTimeout, pop.last_error.class
    end
    assert_equal [], authentication_commands
  end

  def test_tls_verification_not_reused_after_reconnect
    pair = UNIXSocket.pair
    @tls_commands = []
    pop = Net::POP3.new("localhost", 995)
    pop.enable_ssl(verify_mode: OpenSSL::SSL::VERIFY_PEER,
                   cert_store: trusted_store("localhost"))
    pop.ssl_hostname = "localhost.test"
    pop.define_singleton_method(:open_transport) { |_addr, _port| pair[1] }
    server_thread = tls_server_thread(pair[0], "localhost")
    pop.start(@ok_user, @users[@ok_user])
    assert_true pop.tls_verified?
    pop.finish
    server_thread.join(2)

    pair = UNIXSocket.pair
    @tls_commands = []
    second_thread = tls_server_thread(pair[0], "archive")
    pop.ssl_hostname = "localhost.test"
    pop.instance_variable_get(:@ssl_params)[:cert_store] = trusted_store("archive")
    pop.define_singleton_method(:open_transport) { |_addr, _port| pair[1] }
    assert_raise(Net::POPTLSVerificationError) do
      pop.start(@ok_user, @users[@ok_user])
    end
    assert_equal :tls_connected, pop.connection_state
    assert_false pop.tls_verified?
    assert_equal Net::POPTLSVerificationError, pop.last_error.class
    second_thread.join(2)
    assert_equal [], @tls_commands.grep(/\A(?:USER|PASS|APOP)\b/)
  end

  def test_tls_tcp_endpoint_uses_separate_expected_name
    server = TCPServer.new("127.0.0.1", 0)
    port = server.addr[1]
    @tls_commands = []
    key, cert = load_tls_cert("localhost")
    context = OpenSSL::SSL::SSLContext.new
    context.cert = cert
    context.key = key
    server_thread = Thread.start do
      sock = server.accept
      ssl = OpenSSL::SSL::SSLSocket.new(sock, context)
      ssl.sync_close = true
      begin
        ssl.accept
        @tls_commands << :handshake_complete
        ssl.write "+OK ready\r\n"
        while line = ssl.gets
          @tls_commands << line.chomp
          case line
          when /^USER / then ssl.write "+OK\r\n"
          when /^PASS / then ssl.write "+OK\r\n"
          when /^QUIT/ then ssl.write "+OK bye\r\n"; break
          end
        end
      ensure
        ssl.close rescue nil
      end
    end
    pop = Net::POP3.new("127.0.0.1", port)
    pop.enable_ssl(verify_mode: OpenSSL::SSL::VERIFY_PEER,
                   cert_store: trusted_store("localhost"))
    pop.ssl_hostname = "localhost.test"
    pop.start(@ok_user, @users[@ok_user])
    assert_equal :authenticated, pop.connection_state
    assert_true pop.tls_verified?
    assert_equal "localhost.test", pop.ssl_hostname
    pop.finish
    server_thread.join(2)
    assert_equal [:handshake_complete, "USER user", "PASS pass", "QUIT"], @tls_commands
  rescue SystemCallError => e
    omit "local TCP endpoint unavailable: #{e.class}"
  ensure
    server.close if server
  end

  def test_plaintext_configured_client_still_logs_in
    host = "localhost"
    server = TCPServer.new(host, 0)
    port = server.addr[1]
    seen = []
    server_thread = Thread.start do
      sock = server.accept
      begin
        sock.print "+OK ready\r\n"
        while line = sock.gets
          seen << line.chomp
          case line
          when /^USER / then sock.print "+OK\r\n"
          when /^PASS / then sock.print "+OK\r\n"
          when /^QUIT/ then sock.print "+OK bye\r\n"; break
          end
        end
      ensure
        sock.close
      end
    end
    pop = Net::POP3.new(host, port)
    pop.start(@ok_user, @users[@ok_user])
    assert_equal :authenticated, pop.connection_state
    assert_false pop.tls_connected?
    assert_false pop.tls_verified?
    pop.finish
    server_thread.join(2)
    assert_equal ["USER user", "PASS pass", "QUIT"], seen
  rescue SystemCallError => e
    omit "local TCP endpoint unavailable: #{e.class}"
  ensure
    server.close if server
  end

  def run_tls_case(cert_name, identity, handshake_delay: 0)
    pair = UNIXSocket.pair
    @tls_commands = []
    server_thread = tls_server_thread(pair[0], cert_name, handshake_delay: handshake_delay)
    pop = Net::POP3.new("localhost", 995)
    pop.enable_ssl(verify_mode: OpenSSL::SSL::VERIFY_PEER,
                   cert_store: trusted_store(cert_name))
    pop.ssl_hostname = identity
    pop.define_singleton_method(:open_transport) { |_addr, _port| pair[1] }
    begin
      yield pop
    ensure
      server_thread.join(2)
    end
  end

  def tls_server_thread(sock, cert_name, handshake_delay: 0)
    key, cert = load_tls_cert(cert_name)
    context = OpenSSL::SSL::SSLContext.new
    context.cert = cert
    context.key = key
    ssl = OpenSSL::SSL::SSLSocket.new(sock, context)
    ssl.sync_close = true
    Thread.start do
      begin
        sleep handshake_delay if handshake_delay > 0
        ssl.accept
        @tls_commands << :handshake_complete
        ssl.write "+OK ready\r\n"
        while line = ssl.gets
          @tls_commands << line.chomp
          case line
          when /^USER / then ssl.write "+OK\r\n"
          when /^PASS / then ssl.write "+OK\r\n"
          when /^QUIT/ then ssl.write "+OK bye\r\n"; break
          else ssl.write "-ERR unknown\r\n"
          end
        end
      rescue Exception => e
        @tls_commands << [:server_error, e.class]
      ensure
        ssl.close rescue nil
      end
    end
  end

  def tls_commands
    @tls_commands
  end

  def authentication_commands
    @tls_commands.grep_v(Symbol).grep_v(Array).grep(/\A(?:USER|PASS|APOP)\b/)
  end

  def load_tls_cert(name)
    [OpenSSL::PKey::RSA.new(File.read(File.join(FIXTURE_DIR, "#{name}.key"))),
     OpenSSL::X509::Certificate.new(File.read(File.join(FIXTURE_DIR, "#{name}.crt")))]
  end

  def trusted_store(name)
    cert = OpenSSL::X509::Certificate.new(File.read(File.join(FIXTURE_DIR, "#{name}.crt")))
    OpenSSL::X509::Store.new.tap { |store| store.add_cert(cert) }
  end

  def test_popmail
    # totally not representative of real messages, but
    # enough to test frozen bugs
    lines = [ "[ruby-core:85210]" , "[Bug #14416]" ].freeze
    command = Object.new
    command.instance_variable_set(:@lines, lines)

    def command.retr(n)
      @lines.each { |l| yield "#{l}\r\n" }
    end

    def command.top(number, nl)
      @lines.each do |l|
        yield "#{l}\r\n"
        break if (nl -= 1) <= 0
      end
    end

    net_pop = :unused
    popmail = Net::POPMail.new(1, 123, net_pop, command)
    res = popmail.pop
    assert_equal "[ruby-core:85210]\r\n[Bug #14416]\r\n", res
    assert_not_predicate res, :frozen?

    res = popmail.top(1)
    assert_equal "[ruby-core:85210]\r\n", res
    assert_not_predicate res, :frozen?
  end

  def pop_test(apop=false)
    host = 'localhost'
    server = TCPServer.new(host, 0)
    port = server.addr[1]
    server_thread = Thread.start do
      sock = server.accept
      begin
        pop_server_loop(sock, apop)
      ensure
        sock.close
      end
    end
    client_thread = Thread.start do
      begin
        begin
          pop = Net::POP3::APOP(apop).new(host, port)
          #pop.set_debug_output $stderr
          yield pop
        ensure
          begin
            pop.finish
          rescue IOError
            raise unless $!.message == "POP session not yet started"
          end
        end
      ensure
        server.close
      end
    end
    assert_join_threads([client_thread, server_thread])
  end

  def pop_server_loop(sock, apop)
    if apop
      sock.print "+OK ready <#{apop}>\r\n"
    else
      sock.print "+OK ready\r\n"
    end
    user = nil
    while line = sock.gets
      case line
      when /^USER (.+)\r\n/
        user = $1
        if @users.key?(user)
          sock.print "+OK\r\n"
        else
          sock.print "-ERR unknown user\r\n"
        end
      when /^PASS (.+)\r\n/
        if @users[user] == $1
          sock.print "+OK\r\n"
        else
          sock.print "-ERR invalid password\r\n"
        end
      when /^APOP (.+) (.+)\r\n/
        user = $1
        if apop && Digest::MD5.hexdigest("<#{apop}>#{@users[user]}") == $2
          sock.print "+OK\r\n"
        else
          sock.print "-ERR authentication failed\r\n"
        end
      when /^QUIT/
        sock.print "+OK bye\r\n"
        return
      else
        sock.print "-ERR command not recognized\r\n"
        return
      end
    end
  end
end
