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

## Optional Handshake Approval Policy

Both the HTTP adapter and the Rack adapter can apply an optional
`Async::WebSocket::HandshakePolicy` to a handshake. The policy distinguishes
**trusted sources** that the concrete entry attests on the server side from
**application fields** carried by the request (business headers, labels and
so on), which can never satisfy a source requirement on their own.

For the direct HTTP adapter, name the header channels that a trusted edge is
responsible for setting, or pass sources attested by the entry's own server
context:

~~~ ruby
policy = Async::WebSocket::HandshakePolicy.new(["server"], entry: "http")

Protocol::HTTP::Middleware.for do |request|
	Async::WebSocket::Adapters::HTTP.open(
		request,
		policy: policy,
		trusted_headers: {"server" => "x-approved-server-source"},
		protocols: ["ws"],
	) do |connection|
		while message = connection.read
			connection.write(message)
			connection.flush
		end
	end or Protocol::HTTP::Response[404, {}, ["not found"]]
end
~~~

Behind Rack, only the Rack environment is a trusted channel: a front proxy or
trusted middleware sets `env["rack.server_source"]`, while peer-supplied
`HTTP_*` headers stay application data:

~~~ ruby
run lambda {|env|
	Async::WebSocket::Adapters::Rack.open(
		env,
		policy: Async::WebSocket::HandshakePolicy.new(["server"], entry: "rack"),
		protocols: ["ws"],
	) do |connection|
		while message = connection.read
			connection.write(message)
			connection.flush
		end
	end or [200, {}, ["Hello World"]]
}
~~~

When a required source is missing, the handshake is refused with `403` and a
JSON `Ticket` body (`entry`, `approved`, `required_sources`,
`missing_sources`, `trusted_sources`, `application_fields`, `reason`)
explaining exactly which source was absent and which fields were only
application data. Without a `policy`, upgrades, sub-protocol negotiation and
the default entry behavior are unchanged.

A runnable in-memory acceptance harness (two socket-pair entries, same-intent
handshakes, real upgrades and ticket evidence) lives in
[`acceptance/`](../../acceptance/README.md); run it with
`sh acceptance/run.sh`.
