# Verify the *real* wire path: RingServer receives a UDP query and invokes the
# finger's marshalled handle_reply over DRb, end to end, no stubs.
$LOAD_PATH.unshift File.expand_path('../lib', __dir__)
require 'drb/drb'
require 'rinda/ring'
require 'rinda/tuplespace'

PORT = 41_000 + (Process.pid % 1000)
ok = []
def check(ok, name, cond); ok << cond; puts "#{name}=#{cond}"; end

ts = Rinda::TupleSpace.new
rs = Rinda::RingServer.new(ts, ['127.0.0.1'], PORT)
DRb.start_service("druby://127.0.0.1:0")

finger = Rinda::RingFinger.new(['127.0.0.1'], PORT)

# Block form: real UDP broadcast -> RingServer -> DRb handle_reply -> block.
seen = []
thread = Thread.new { finger.lookup_ring(0.5) { |found| seen << found } }
thread.join
check(ok, 'wire_block_receives_tuplespace', seen.size == 1 && seen.first.equal?(ts))

# Any form returns the live TupleSpace as primary.
primary = finger.lookup_ring_any(0.5)
check(ok, 'wire_any_primary_is_tuplespace', primary.equal?(ts))
check(ok, 'wire_to_a_is_array', finger.to_a.is_a?(Array))

# each enumeration works without raising.
enum_seen = []
finger.each { |x| enum_seen << x }
check(ok, 'wire_each_yields_primary', enum_seen.include?(ts))

rs.shutdown
puts ok.all? ? 'ALL_OK' : 'FAIL'
exit(ok.all? ? 0 : 1)
