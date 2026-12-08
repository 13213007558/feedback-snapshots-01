require 'msgpack'
v={'body'=>'abc','fields'=>[1,2]}; raise 'bad baseline' unless MessagePack.unpack(MessagePack.pack(v))==v
puts "baseline OK"
