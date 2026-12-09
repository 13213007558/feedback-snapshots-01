require "rack"
require "rack/mock"
app = Rack::Builder.new { run ->(_) { [200, {"content-type" => "text/plain"}, ["baseline"]] } }
reply = Rack::MockRequest.new(app).get("/")
raise "unexpected Rack response" unless reply.status == 200 && reply.body == "baseline"
puts "baseline OK"
