# Getting Started

This guide shows you how to implement a basic client and server.

## Installation

Add the gem to your project:

~~~ bash
$ bundle add async-websocket
~~~

## Overview Video

<content:youtube-video id="aHop4Yyjs_o" />

## Client Implementation

~~~ ruby
#!/usr/bin/env ruby

require 'async'
require 'async/http/endpoint'
require 'async/websocket/client'

USER = ARGV.pop || "anonymous"
URL = ARGV.pop || "http://localhost:7070"

Async do |task|
	endpoint = Async::HTTP::Endpoint.parse(URL)
	
	Async::WebSocket::Client.connect(endpoint) do |connection|
		input_task = task.async do
			while line = $stdin.gets
				connection.write({user: USER, text: line})
				connection.flush
			end
		end
		
		# Generate a text message by geneating a JSON payload from a hash:
		connection.write(Protocol::WebSocket::TextMessage.generate({
			user: USER,
			status: "connected",
		}))
		
		while message = connection.read
			puts message.inspect
		end
	ensure
		input_task&.stop
	end
end
~~~

### Force HTTP/1 Connection

This forces the endpoint to connect using `HTTP/1.1`.

~~~ ruby
endpoint = Async::HTTP::Endpoint.parse("https://remote-server.com", alpn_protocols: Async::HTTP::Protocol::HTTP11.names)

Async::WebSocket::Client.connect(endpoint) do ...
~~~

You may want to use this if the server advertises `HTTP/2` but doesn't support `HTTP/2` for WebSocket connections.

## Temporary Receive Handoff (Diagnostics)

Sometimes a diagnostic tool needs to read from an already established WebSocket session for a short period, after which the original application continues the same conversation. `Connection#receive_handoff` temporarily transfers the receive read right to a `ReceiveLease` for the duration of a block:

~~~ ruby
Async::WebSocket::Client.connect(endpoint) do |connection|
	while message = connection.read
		if needs_diagnosis?(message)
			# The diagnostic becomes the sole reader for this block.
			connection.receive_handoff do |diagnostic|
				sample = diagnostic.read
				diagnose(sample)
				# The diagnostic returns early after reading what it needs.
			end
			# The lease is returned automatically; `connection` resumes reading
			# the same session. No close or pool release has happened.
		else
			handle(message)
		end
	end
end
~~~

The handoff lifecycle provides these guarantees:

- **One reader at a time**: while a lease is active, `Connection#read` raises `Async::WebSocket::ReadershipError` and a second handoff is rejected.
- **Control frames stay protocol-correct**: lease reads pass through the normal frame dispatch, so incoming pings are answered with pongs and a peer close is processed as the end of the session.
- **Only the read right changes hands**: `ReceiveLease` exposes `read` and `closed?` only. It cannot send frames, close the connection, or return the pooled HTTP connection.
- **Teardown stays with the owner**: `Connection#close` ends the underlying connection and, for the client stack, closes the pool-aware framer and releases the pooled connection exactly once, exactly as in ordinary usage.

For explicit lifecycle control, create and return the lease yourself:

~~~ ruby
lease = connection.receive_handoff
begin
	message = lease.read
ensure
	lease.return!
end
~~~

A runnable acceptance check that uses an in-memory connection with real frames and pool records is included at `examples/receive_handoff/verify.rb`:

~~~ bash
$ sh .feedback/ruby-env.sh ruby examples/receive_handoff/verify.rb
~~~

## Server Side with Rack & Falcon

~~~ ruby
#!/usr/bin/env -S falcon serve --bind http://localhost:7070 --count 1 -c

require 'async/websocket/adapters/rack'
require 'set'

$connections = Set.new

run lambda {|env|
	Async::WebSocket::Adapters::Rack.open(env, protocols: ['ws']) do |connection|
		$connections << connection
		
		while message = connection.read
			$connections.each do |connection|
				connection.write(message)
				connection.flush
			end
		end
	ensure
		$connections.delete(connection)
	end or [200, {}, ["Hello World"]]
}
~~~
