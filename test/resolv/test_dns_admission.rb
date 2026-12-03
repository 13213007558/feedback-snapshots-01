# frozen_string_literal: false
require 'test/unit'
require 'resolv'

class TestResolvDNSAdmission < Test::Unit::TestCase
  # Two fictitious search suffixes, each served by its own registered resolver.
  SUFFIX_A = 'corp.test'
  SUFFIX_B = 'dc.test'
  RESOLVER_A = ['192.0.2.10', 5300]
  RESOLVER_B = ['192.0.2.20', 5300]
  RESOLVER_DEFAULT = ['192.0.2.30', 5300]

  # A stand-in requester that never opens a socket.  Each call to #request is
  # answered from an in-process script keyed by the candidate name, while the
  # transport, candidate and target resolver are recorded for reconciliation.
  class ScriptedRequester
    attr_reader :transport, :requests, :closed

    def initialize(transport, script)
      @transport = transport
      @script = script
      @requests = []
      @closed = false
      @senders = {}
      @socks = []
    end

    def reusable?
      true
    end

    def send_failed
    end

    def sender(msg, data, host, port)
      Sender.new(data, host, port)
    end

    def request(sender, tout)
      @requests << {
        candidate: sender.data.to_s,
        host: sender.host,
        port: sender.port,
        transport: @transport,
      }
      reply = @script.fetch(sender.data.to_s).call
      [reply, sender.data]
    end

    def close
      @closed = true
    end

    class Sender
      attr_reader :data, :host, :port

      def initialize(reply_name, host, port)
        @data = reply_name
        @host = host
        @port = port
      end

      def send
      end
    end
  end

  # The TCP stand-in is a genuine Requester::TCP subclass so the resolver's
  # stream-transport checks (<tt>Requester::TCP === requester</tt>) accept it,
  # but every method that would touch a socket is replaced by the in-process
  # script shared with ScriptedRequester.
  class ScriptedTCPRequester < Resolv::DNS::Requester::TCP
    attr_reader :transport, :requests, :closed

    def initialize(script)
      @script = script
      @requests = []
      @closed = false
      @transport = :tcp
      @socks = []
      @senders = {}
      @reusable = true
    end

    def sender(msg, data, host = @host, port = @port)
      ScriptedRequester::Sender.new(data, host, port)
    end

    def request(sender, tout)
      @requests << {
        candidate: sender.data.to_s,
        host: sender.host,
        port: sender.port,
        transport: :tcp,
      }
      reply = @script.fetch(sender.data.to_s).call
      [reply, sender.data]
    end

    def close
      @closed = true
    end
  end

  def setup
    @save_do_not_reverse_lookup = BasicSocket.do_not_reverse_lookup
    BasicSocket.do_not_reverse_lookup = true
  end

  def teardown
    BasicSocket.do_not_reverse_lookup = @save_do_not_reverse_lookup
  end

  def response(candidate, rcode: Resolv::DNS::RCode::NoError, tc: 0, addresses: [])
    answer_name = "#{candidate}."
    msg = Resolv::DNS::Message.new
    msg.qr = 1
    msg.rd = 1
    msg.ra = 1
    msg.rcode = rcode
    msg.tc = tc
    addresses.each do |ip|
      msg.add_answer(answer_name, 3600, Resolv::DNS::Resource::IN::A.new(ip))
    end
    msg
  end

  # Builds a DNS client whose UDP and TCP requesters are the supplied stand-ins.
  # The same client is reused across the queries of a test.
  def build_client(udp_requester, tcp_requesters)
    dns = Resolv::DNS.new(
      nameserver_port: [RESOLVER_A, RESOLVER_B, RESOLVER_DEFAULT],
      search: [SUFFIX_A, SUFFIX_B],
      ndots: 1,
    )
    dns.define_singleton_method(:make_udp_requester) { udp_requester }
    dns.define_singleton_method(:make_tcp_requester) do |host, port|
      tcp_requesters.fetch([host, port])
    end
    dns
  end

  def admission
    Resolv::DNS::Admission.new(
      { SUFFIX_A => [RESOLVER_A], SUFFIX_B => [RESOLVER_B] },
      default_nameservers: [RESOLVER_DEFAULT],
    )
  end

  def test_admission_selects_registered_nameserver_per_suffix
    policy = admission
    assert policy.permit?("host.#{SUFFIX_A}", *RESOLVER_A)
    assert !policy.permit?("host.#{SUFFIX_A}", *RESOLVER_B)
    assert policy.permit?("host.#{SUFFIX_B}", *RESOLVER_B)
    assert !policy.permit?("host.#{SUFFIX_B}", *RESOLVER_A)

    # Absolute names and unmatched suffixes use the common entry point.
    assert policy.permit?('host.other.test', *RESOLVER_DEFAULT)
    assert !policy.permit?('host.other.test', *RESOLVER_A)

    # Without a default, an unmatched suffix is refused entirely.
    strict = Resolv::DNS::Admission.new({ SUFFIX_A => [RESOLVER_A] })
    assert_nil strict.nameservers_for('host.other.test')
    assert !strict.permit?('host.other.test', *RESOLVER_A)
  end

  def test_longest_suffix_wins_and_ports_normalize
    policy = Resolv::DNS::Admission.new(
      { 'example.com' => ['10.0.0.1'],
        'a.example.com' => [['10.0.0.2', 5353]] },
    )
    assert_equal [['10.0.0.2', 5353]], policy.nameservers_for('x.a.example.com')
    assert_equal [['10.0.0.1', 53]], policy.nameservers_for('x.example.com')
  end

  def test_audit_records_ordered_events
    audit = Resolv::DNS::Audit.new
    audit.record(:candidate, candidate: 'a')
    audit.record(:query, candidate: 'a', transport: :udp)
    assert_equal [{ phase: :candidate, seq: 0, candidate: 'a' },
                  { phase: :query, seq: 1, candidate: 'a', transport: :udp }],
                 audit.events
    assert_equal [:query], audit.events_for(:query).map { |e| e[:phase] }
    audit.clear
    assert_empty audit.events
  end

  # First candidate group gets an NXDOMAIN over UDP; the second group's UDP
  # answer is truncated, so the existing TCP retry carries the real answer.
  # The TCP retry must still target the resolver admitted for that candidate.
  def test_short_name_udp_nxdomain_then_tcp_fallback_keeps_admitted_resolver
    host = 'app'
    candidate_a = "#{host}.#{SUFFIX_A}"
    candidate_b = "#{host}.#{SUFFIX_B}"

    udp = ScriptedRequester.new(:udp, {
      candidate_a => -> { response(candidate_a, rcode: Resolv::DNS::RCode::NXDomain) },
      candidate_b => -> { response(candidate_b, tc: 1, addresses: ['192.0.2.2']) },
    })
    tcp_b = ScriptedTCPRequester.new({
      candidate_b => -> { response(candidate_b, addresses: ['192.0.2.2']) },
    })
    tcp_a = ScriptedTCPRequester.new({})

    dns = build_client(udp, { RESOLVER_B => tcp_b, RESOLVER_A => tcp_a })
    audit = Resolv::DNS::Audit.new

    addresses = dns.getaddresses(host, admission: admission, audit: audit)
                              .map(&:to_s)

    assert_equal ['192.0.2.2'], addresses

    # Candidate generation and admission decisions are both on record.
    candidate_events = audit.events_for(:candidate).map { |e| e[:candidate] }
    assert_equal [candidate_a, candidate_b], candidate_events

    admission_events = audit.events_for(:admission)
    assert_equal [[:allowed, RESOLVER_A], [:allowed, RESOLVER_B]],
                 admission_events.map { |e|
                   [e[:decision], e[:nameservers].first]
                 }

    # The queries actually sent: candidate A only over UDP to resolver A,
    # then candidate B over UDP and TCP, both to resolver B.
    assert_equal [
      { candidate: candidate_a, host: RESOLVER_A[0], port: RESOLVER_A[1], transport: :udp },
      { candidate: candidate_b, host: RESOLVER_B[0], port: RESOLVER_B[1], transport: :udp },
      { candidate: candidate_b, host: RESOLVER_B[0], port: RESOLVER_B[1], transport: :tcp },
    ], udp.requests + tcp_b.requests

    assert_empty tcp_a.requests
    assert_equal [:udp, :udp, :tcp], audit.events_for(:query).map { |e| e[:transport] }

    # The TCP answer is the one adopted as the business result.
    result = audit.events_for(:result)
    assert_equal 1, result.size
    assert_equal candidate_b, result[0][:candidate]
    assert_equal :tcp, result[0][:transport]
    assert_equal RESOLVER_B[0], result[0][:nameserver]

    answers = audit.events_for(:answer)
    assert_equal [Resolv::DNS::RCode::NXDomain,
                  Resolv::DNS::RCode::NoError,
                  Resolv::DNS::RCode::NoError], answers.map { |e| e[:rcode] }
    assert_equal [false, true, false], answers.map { |e| e[:truncated] }
  end

  # Reusing one client: a short name governed by different rules, then an
  # absolute name.  Each query is reconciled independently.
  def test_reused_client_applies_per_query_rules_and_absolute_name
    host_a = 'svc.corp.test'
    absolute = 'entry.other.test'

    udp = ScriptedRequester.new(:udp, {
      host_a => -> { response(host_a, addresses: ['192.0.2.11']) },
      absolute => -> { response(absolute, addresses: ['192.0.2.33']) },
    })
    dns = build_client(udp, {})
    dns.timeouts = [1]

    # Query 1: a suffix that is only allowed on resolver A.
    audit_one = Resolv::DNS::Audit.new
    first = dns.getresources(host_a, Resolv::DNS::Resource::IN::A,
                             admission: admission, audit: audit_one)
    assert_equal ['192.0.2.11'], first.map { |r| r.address.to_s }
    assert_equal [{ candidate: host_a, host: RESOLVER_A[0],
                    port: RESOLVER_A[1], transport: :udp }], udp.requests
    assert_equal [:allowed], audit_one.events_for(:admission).map { |e| e[:decision] }
    assert_equal [RESOLVER_A], audit_one.events_for(:admission)[0][:nameservers]
    assert_equal host_a, audit_one.events_for(:result)[0][:candidate]

    # Query 2: an absolute name takes the common entry point, never a suffix
    # resolver, even though the same client and stand-in are reused.
    audit_two = Resolv::DNS::Audit.new
    second = dns.getresources(absolute, Resolv::DNS::Resource::IN::A,
                              admission: admission, audit: audit_two)
    assert_equal ['192.0.2.33'], second.map { |r| r.address.to_s }
    assert_equal [{ candidate: absolute, host: RESOLVER_DEFAULT[0],
                    port: RESOLVER_DEFAULT[1], transport: :udp }],
                 udp.requests.last(1)
    candidates = audit_two.events_for(:candidate)
    assert_equal [absolute], candidates.map { |e| e[:candidate] }
    assert_equal true, candidates[0][:absolute]
    assert_equal [RESOLVER_DEFAULT],
                 audit_two.events_for(:admission)[0][:nameservers]
    assert_equal RESOLVER_DEFAULT[0],
                 audit_two.events_for(:result)[0][:nameserver]

    # The two audits stay independent.
    assert_equal 1, audit_one.events_for(:result).size
    assert_equal 1, audit_two.events_for(:result).size
  end

  # A candidate whose suffix has no registered nameserver is denied without
  # any query leaving the client.  The short name expands to both search
  # suffixes; the policy only registers resolver A, so the second suffix is
  # refused and nothing is returned.
  def test_denied_candidate_sends_no_query
    udp = ScriptedRequester.new(:udp, {
      "host.#{SUFFIX_A}" => -> {
        response("host.#{SUFFIX_A}", rcode: Resolv::DNS::RCode::NXDomain)
      },
    })
    dns = build_client(udp, {})
    dns.timeouts = [1]
    audit = Resolv::DNS::Audit.new

    strict = Resolv::DNS::Admission.new({ SUFFIX_A => [RESOLVER_A] })

    assert_raise(Resolv::ResolvError) do
      dns.getresource('host', Resolv::DNS::Resource::IN::A,
                      admission: strict, audit: audit)
    end

    # Only the registered suffix was queried; the denied ones never left.
    assert_equal ["host.#{SUFFIX_A}"], udp.requests.map { |r| r[:candidate] }
    decisions = audit.events_for(:admission).map { |e|
      [e[:candidate], e[:decision]]
    }
    assert_equal [["host.#{SUFFIX_A}", :allowed],
                  ["host.#{SUFFIX_B}", :denied],
                  ["host", :denied]], decisions
    assert_equal 1, audit.events_for(:query).size
    assert_empty audit.events_for(:result)
  end
end
