#!/usr/bin/env ruby
# frozen_string_literal: true

require "stringio"
require "tmpdir"
require "webrick"

ROOT = Dir.mktmpdir("classified-documents")

FILES = {
  "handbook.txt"      => ["public handbook", Time.local(2026, 3, 1, 9, 0, 0), :public],
  "budget.txt"        => ["internal budget", Time.local(2026, 3, 2, 9, 0, 0), :internal],
  "launch-notes.txt"  => ["staged launch", Time.local(2026, 3, 3, 9, 0, 0), :staged],
}

CLASSIFICATION = {
  "handbook.txt"     => :public,
  "budget.txt"       => :internal,
  "launch-notes.txt" => { level: :public, published: false },
}

FILES.each do |name, (body, mtime, _)|
  path = File.join(ROOT, name)
  File.write(path, body)
  File.utime(mtime, mtime, path)
end

logger = WEBrick::Log.new(File::NULL, WEBrick::BasicLog::WARN)
server = WEBrick::HTTPServer.new(
  Port: 0, DoNotListen: true, Logger: logger, AccessLog: []
)
server.mount("/", WEBrick::HTTPServlet::FileHandler, ROOT,
             FancyIndexing: true,
             Classification: CLASSIFICATION,
             Viewer: ->(req) { req.attributes[:viewer] || :public })

def request(server, path, viewer)
  raw = "GET #{path} HTTP/1.1\r\nHost: example.test\r\n\r\n"
  req = WEBrick::HTTPRequest.new(server.config)
  req.parse(StringIO.new(raw))
  req.attributes[:viewer] = viewer
  res = WEBrick::HTTPResponse.new(server.config)
  res.request_method = req.request_method
  res.request_uri = req.request_uri
  res.request_http_version = req.http_version
  res.keep_alive = false
  begin
    server.service(req, res)
  rescue WEBrick::HTTPStatus::Status => ex
    res.set_error(ex)
  end
  res.setup_header
  body = res.body
  body = body.read.tap { body.close } if body.respond_to?(:read)
  [res, body]
end

def links(body)
  body.scan(/<TD class="name"><A HREF="([^"]+)"/).flatten
      .reject { |href| href == ".." || href.start_with?("?") }
end

def show(server, viewer, path)
  res, body = request(server, path, viewer)
  if path == "/" && res.status == 200
    puts format("%-8s GET %-18s %s links=%p", viewer, path, res.status, links(body))
  else
    puts format("%-8s GET %-18s %s body=%p", viewer, path, res.status, body[0, 40])
  end
end

puts "Public scope (partner):"
show(server, :public, "/")
%w[/handbook.txt /budget.txt /launch-notes.txt].each { |path| show(server, :public, path) }

puts
puts "Internal scope:"
show(server, :internal, "/")
%w[/budget.txt /launch-notes.txt].each { |path| show(server, :internal, path) }

puts
puts "A new entry arrives after the map was built:"
late = File.join(ROOT, "late.txt")
File.write(late, "late arrival")
File.utime(Time.local(2026, 11, 29, 12, 0, 0), Time.local(2026, 11, 29, 12, 0, 0), late)
show(server, :public, "/")
show(server, :public, "/late.txt")
show(server, :internal, "/late.txt")

server.shutdown
