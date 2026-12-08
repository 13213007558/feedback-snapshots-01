require 'redis'
r=Redis.new(host:'127.0.0.1',port:6379); raise 'bad baseline' unless r.respond_to?(:scan) && r.respond_to?(:pttl)
puts "baseline OK"
