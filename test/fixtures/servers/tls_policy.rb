#!/usr/bin/env ruby
# frozen_string_literal: true

require 'json'
require 'openssl'
require File.join(__dir__, 'server')

# A TLS server that records the handshake settings of every connection it
# accepts, so a test can see which policy a socket was opened under.
#
# GET /foo answers with the connection's id, e.g. "connection-1".
# GET /long answers with a Content-Length and then sends the body in pieces,
# leaving the response in progress while the test updates the client policy.
# GET /handshakes answers with the settings recorded so far, one object per
# accepted (completed) handshake:
#
#   { "id" => 1, "sni" => "127.0.0.1", "client_cert" => false }
#
# The connection id in each answer is the same id as in /handshakes, so a
# test can tell a reused socket from a new handshake, and which policy that
# handshake was made under.
#
# Set TLS_POLICY_CERT_DIR to a directory holding the certificate to serve
# (127.0.0.1.cert.crt/.key by default), so a test can start the server with
# one identity and swap in another to make the next handshake fail.
data = ENV['TLS_POLICY_CERT_DIR'] || File.join(__dir__, '..', 'data')
cert = OpenSSL::X509::Certificate.new(File.read(File.join(data, '127.0.0.1.cert.crt')))
key = OpenSSL::PKey.read(File.read(File.join(data, '127.0.0.1.cert.key')))
context = OpenSSL::SSL::SSLContext.new
context.cert = cert
context.key = key

handshakes = []
handshake_mutex = Mutex.new

serve('127.0.0.1', 9443) do |socket|
  ssl = OpenSSL::SSL::SSLSocket.new(socket, context)
  begin
    ssl.accept
    record = handshake_mutex.synchronize do
      handshakes << {
        'id' => handshakes.length + 1,
        'sni' => ssl.hostname,
        'client_cert' => !ssl.peer_cert.nil?
      }
      handshakes.last
    end
    request_line = read_request_head(ssl)
    path = request_line.split(' ')[1]
    fingerprint = OpenSSL::Digest::SHA256.hexdigest(cert.to_der)

    case path
    when '/handshakes'
      body = JSON.generate(handshake_mutex.synchronize { handshakes.dup })
      ssl.write("HTTP/1.1 200 OK\r\nX-Certificate: #{fingerprint}\r\nContent-Length: #{body.bytesize}\r\n\r\n#{body}")
    when '/long'
      body = "connection-#{record['id']}:complete"
      ssl.write("HTTP/1.1 200 OK\r\nX-Certificate: #{fingerprint}\r\nContent-Length: #{body.bytesize}\r\n\r\n")
      ssl.flush
      body.scan(/.{1,5}/m).each do |piece|
        sleep(0.15)
        ssl.write(piece)
        ssl.flush
      end
    else
      body = "connection-#{record['id']}"
      ssl.write("HTTP/1.1 200 OK\r\nX-Certificate: #{fingerprint}\r\nContent-Length: #{body.bytesize}\r\n\r\n#{body}")
    end
    ssl.flush
  rescue OpenSSL::SSL::SSLError, EOFError, IOError, SystemCallError
    # client went away, nothing to do
  ensure
    ssl.close rescue nil
  end
end
