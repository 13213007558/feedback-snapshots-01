# frozen_string_literal: true

# Demonstrates a streamed download whose approval is checked before every chunk.
#
# Runs two requests against the same Hanami action:
#
# 1. A complete stream, with the approval held for the whole download.
# 2. A stream whose approval is withdrawn after the client received the first chunk.
#
# The output is the evidence itself: the raw response headers that reach the client before the
# body is read, the chunks actually enumerated, the source closure on abort, the abort reason, and
# a continuation through a separate, business-controlled entry with its own fresh grant.
#
# Run from the repository root:
#
#   sh .feedback/ruby-env.sh ruby script/stream_authorization_demo.rb

$LOAD_PATH.unshift File.expand_path("../lib", __dir__)

require "hanami/action"
require "rack"

# A download source that records each chunk as it is pulled, and each time it is closed.
class DownloadSource
  attr_reader :read, :close_count

  def initialize(rows)
    @rows = rows
    @read = []
    @close_count = 0
  end

  def each
    @rows.each do |row|
      @read << row
      yield row
    end
  end

  def close
    @close_count += 1
  end
end

# The business decision behind a grant. A real app would consult its own policy.
class DownloadPolicy
  def initialize
    @allowed = true
  end

  def allowed? = @allowed

  def revoke! = @allowed = false
end

# The download action. The approval lives in a grant, checked before each chunk.
class Download
  def self.action_for(source, grant, created)
    Class.new(Hanami::Action) do
      define_method(:handle) do |_request, response|
        response.format = :json
        response.headers["x-download-id"] = "export-42"
        response.headers["cache-control"] = "no-store"
        created << response.stream(source, grant: grant)
      end
    end
  end
end

# The separate entry the business controls for carrying on after an abort. It builds a new,
# independent response with its own headers and its own fresh grant.
class ResumeDownload
  def self.action_for(aborted_stream, remaining, grant, created)
    Class.new(Hanami::Action) do
      define_method(:handle) do |_request, response|
        response.status = 206
        response.headers["x-download-id"] = "export-42"
        response.headers["content-range"] = "rows 1-2/3"
        created << aborted_stream.continue(grant: grant, chunks: remaining)
        response.body = created.last
      end
    end
  end
end

# Renders the head exactly as Rack gave it. Transfer-Encoding is added by the server, because a
# stream without a length is sent chunked; it is labelled so it is not mistaken for a Rack header.
def write_head(status, headers, server_headers: [])
  lines = ["HTTP/1.1 #{status} #{Hanami::Http::Status.message_for(status)}"]
  headers.each { |name, value| lines << "#{name}: #{value}" }
  server_headers.each { |name, value| lines << "#{name}: #{value}" }
  puts lines.join("\n")
  puts
end

def write_chunk(index, chunk)
  printf("%04d  %-12s %d bytes\n", index, chunk.inspect, chunk.bytesize)
end

def write_trailers(trailers)
  return if trailers.empty?

  puts "-- trailers (sent after the last chunk by a trailer-capable server) --"
  trailers.each { |name, value| puts "#{name}: #{value}" }
  puts
end

def run(action)
  env = Rack::MockRequest.env_for("/download", "HTTP_ACCEPT" => "application/json")
  Rack::Lint.new(->(_env) { action.new.call(_env).to_a }).call(env)
end

policy = DownloadPolicy.new
source = DownloadSource.new(["row 0\n", "row 1\n", "row 2\n"])

puts "=" * 78
puts "1. COMPLETE STREAM: approval holds for the whole download"
puts "=" * 78
puts

complete_grant = Hanami::Action::Stream::Grant.new(id: "export-42") { policy.allowed? }
created = []
status, headers, body = run(Download.action_for(source, complete_grant, created))
stream = created.last

write_head(status, headers, server_headers: [["transfer-encoding", "chunked"]])
puts "-- headers handed to the client; the body has not been read yet --"
puts "source read so far: #{source.read.inspect}"
puts

delivered = []
body.each do |chunk|
  delivered << chunk
  write_chunk(delivered.size, chunk)
end
body.close

puts
puts "chunks delivered:      #{delivered.size}"
puts "source read:           #{source.read.inspect}"
puts "source closed:         #{source.close_count == 1} (close calls: #{source.close_count})"
puts "stream chunks sent:    #{stream.chunks_sent}"
puts "stream aborted:        #{stream.aborted?}"
puts "trailers:              #{stream.trailers.inspect} (none: the stream completed)"
puts

puts "=" * 78
puts "2. WITHDRAWN AFTER THE FIRST CHUNK: the client already has the headers"
puts "=" * 78
puts

policy = DownloadPolicy.new
source = DownloadSource.new(["row 0\n", "row 1\n", "row 2\n"])
grant = Hanami::Action::Stream::Grant.new(
  id: "export-42",
  abort_reason: "download access was revoked"
) { policy.allowed? }

created = []
status, headers, body = run(Download.action_for(source, grant, created))
stream = created.last

write_head(status, headers, server_headers: [["transfer-encoding", "chunked"]])
puts "-- headers handed to the client; the body has not been read yet --"
puts "source read so far: #{source.read.inspect}"
puts

delivered = []
error = nil
begin
  body.each do |chunk|
    delivered << chunk
    write_chunk(delivered.size, chunk)

    next unless delivered.size == 1

    policy.revoke!
    puts "      ^ approval withdrawn by the business (grant #{grant.id})"
    puts "      ^ asking the server for the next chunk"
  end
rescue Hanami::Action::StreamAbortedError => exception
  error = exception
ensure
  body.close
end

puts
puts "-- abort --"
puts "error class:           #{error.class}"
puts "reason:                #{error.reason.inspect}"
puts "chunks sent:           #{error.chunks_sent}"
puts "grant id:              #{error.grant_id}"
puts "status already sent:   #{status} (it cannot change now)"
puts "source read:           #{source.read.inspect}  (row 1 was never read)"
puts "source closed:         #{source.close_count == 1} (close calls: #{source.close_count})"
puts "stream aborted:        #{stream.aborted?}"
puts "stream abort reason:   #{stream.abort_reason.inspect}"
puts
write_trailers(stream.trailers)

puts "=" * 78
puts "3. CONTINUATION: a separate entry with a fresh, independently revocable grant"
puts "=" * 78
puts

begin
  stream.continue(grant: grant, chunks: ["row 1\n", "row 2\n"])
rescue Hanami::Action::GrantReusedError => exception
  puts "reusing the old grant is refused:"
  puts "  #{exception.class}: #{exception.message.lines.first.strip}"
  puts
end

remaining = ["row 1\n", "row 2\n"]
resume_grant = Hanami::Action::Stream::Grant.new(id: "export-42-resume") { true }
resumed_streams = []
status, headers, body = run(ResumeDownload.action_for(stream, remaining, resume_grant, resumed_streams))

write_head(status, headers, server_headers: [["transfer-encoding", "chunked"]])
resumed = []
body.each { |chunk| resumed << chunk; write_chunk(resumed.size, chunk) }
body.close

puts
puts "chunks delivered:      #{resumed.size} #{resumed.inspect}"
puts "continuation aborted:  #{resumed_streams.last.aborted?}"
puts "continuation grant:    #{resume_grant.id} (a different grant from #{grant.id})"
