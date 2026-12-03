# frozen_string_literal: false
require 'test/unit'
require 'resolv'

class TestResolvDNSForensics < Test::Unit::TestCase
  A = Resolv::DNS::Resource::IN::A
  CNAME = Resolv::DNS::Resource::IN::CNAME

  # Serves one already constructed DNS reply to every request.  It never opens
  # a socket, so the packet inventory and the callback order come only from the
  # local reply.
  class LocalReplyDNS < Resolv::DNS
    attr_reader :reply, :requests

    def initialize(reply)
      super(nameserver: ['127.0.0.1'], search: [], use_ipv6: false)
      @reply = reply
      @requests = []
    end

    def fetch_resource(name, typeclass)
      name = Resolv::DNS::Name.create(name)
      @requests << [name.to_s, typeclass]
      yield @reply, name
    end
  end

  def build_packet(question, answer: [], authority: [], additional: [])
    message = Resolv::DNS::Message.new(0x4d2)
    message.qr = 1
    message.rd = 1
    message.ra = 1
    message.add_question(question, A)
    answer.each { |owner, ttl, data| message.add_answer(owner, ttl, data) }
    authority.each { |owner, ttl, data| message.add_authority(owner, ttl, data) }
    additional.each { |owner, ttl, data| message.add_additional(owner, ttl, data) }
    [message, Resolv::DNS::Message.decode(message.encode)]
  end

  # An independent inventory of the packet, read from the message that was
  # constructed rather than from the message handed to the resolver.
  def manifest(message)
    entries = []
    [['answer', message.answer], ['authority', message.authority], ['additional', message.additional]].each do |section, records|
      records.each_with_index do |(owner, ttl, data), index|
        entries << [section, index, owner.to_s, data.class::TypeValue, ttl, record_value(data)]
      end
    end
    entries
  end

  # Maps each resource object in the decoded reply to the section and position
  # it occupies.  Object identity is required here: two records can carry the
  # same owner, type, TTL and address, but they are still different evidence.
  def provenance(reply)
    map = {}.compare_by_identity
    [['answer', reply.answer], ['authority', reply.authority], ['additional', reply.additional]].each do |section, records|
      records.each_with_index do |(owner, ttl, data), index|
        map[data] = [section, index, owner.to_s, data.class::TypeValue, record_value(data)]
      end
    end
    map
  end

  def record_value(data)
    case data
    when A
      data.address.to_s
    when CNAME
      data.name.to_s
    else
      data.class.name
    end
  end

  # Runs an enumeration to completion, or up to +limit+ deliveries when one is
  # given, and reports both the callback order and the requests that produced
  # it.
  def delivery_trace(reply, name, typeclass = A, limit: nil)
    map = provenance(reply)
    dns = LocalReplyDNS.new(reply)
    trace = []
    dns.each_resource(name, typeclass) do |resource|
      trace << map.fetch(resource)
      break if limit && trace.length == limit
    end
    [trace, dns.requests]
  end

  def test_direct_and_alias_queries_return_the_same_address_from_different_evidence
    direct_source, direct_reply = build_packet(
      'direct.example.',
      answer: [
        ['direct.example.', 600, A.new('192.0.2.44')],
      ],
      additional: [
        ['extra.example.', 60, A.new('192.0.2.44')],
      ],
    )
    alias_source, alias_reply = build_packet(
      'alias.example.',
      answer: [
        ['alias.example.', 600, CNAME.new(Resolv::DNS::Name.create('direct.example.'))],
        ['direct.example.', 600, A.new('192.0.2.44')],
      ],
      additional: [
        ['extra.example.', 60, A.new('192.0.2.44')],
      ],
    )

    assert_equal([
      ['answer', 0, 'direct.example', 1, 600, '192.0.2.44'],
      ['additional', 0, 'extra.example', 1, 60, '192.0.2.44'],
    ], manifest(direct_source))
    assert_equal([
      ['answer', 0, 'alias.example', 5, 600, 'direct.example'],
      ['answer', 1, 'direct.example', 1, 600, '192.0.2.44'],
      ['additional', 0, 'extra.example', 1, 60, '192.0.2.44'],
    ], manifest(alias_source))

    direct_resources = LocalReplyDNS.new(direct_reply).getresources('direct.example.', A)
    alias_resources = LocalReplyDNS.new(alias_reply).getresources('alias.example.', A)
    assert_equal(['192.0.2.44'], direct_resources.map { |resource| resource.address.to_s })
    assert_equal(['192.0.2.44'], alias_resources.map { |resource| resource.address.to_s })

    direct_dns = LocalReplyDNS.new(direct_reply)
    alias_dns = LocalReplyDNS.new(alias_reply)
    assert_equal(['192.0.2.44'], direct_dns.getaddresses('direct.example.').map(&:to_s))
    assert_equal(['192.0.2.44'], alias_dns.getaddresses('alias.example.').map(&:to_s))
    assert_equal('192.0.2.44', direct_dns.getaddress('direct.example.').to_s)
    assert_equal('192.0.2.44', alias_dns.getaddress('alias.example.').to_s)
    assert_equal('192.0.2.44', direct_dns.getresource('direct.example.', A).address.to_s)
    assert_equal('192.0.2.44', alias_dns.getresource('alias.example.', A).address.to_s)

    direct_trace, direct_requests = delivery_trace(direct_reply, 'direct.example.')
    alias_trace, alias_requests = delivery_trace(alias_reply, 'alias.example.')
    assert_equal([['answer', 0, 'direct.example', 1, '192.0.2.44']], direct_trace)
    assert_equal([['answer', 1, 'direct.example', 1, '192.0.2.44']], alias_trace)
    assert_equal([['direct.example', A]], direct_requests)
    assert_equal([['alias.example', A]], alias_requests)
  end

  def test_record_found_only_in_additional_reports_additional_provenance
    source, reply = build_packet(
      'meta.example.',
      additional: [
        ['meta.example.', 30, A.new('192.0.2.44')],
        ['extra.example.', 30, A.new('192.0.2.44')],
      ],
    )

    assert_equal([
      ['additional', 0, 'meta.example', 1, 30, '192.0.2.44'],
      ['additional', 1, 'extra.example', 1, 30, '192.0.2.44'],
    ], manifest(source))

    dns = LocalReplyDNS.new(reply)
    assert_equal(['192.0.2.44'], dns.getresources('meta.example.', A).map { |resource| resource.address.to_s })
    assert_equal(['192.0.2.44'], dns.getaddresses('meta.example.').map(&:to_s))
    assert_equal('192.0.2.44', dns.getaddress('meta.example.').to_s)
    assert_equal('192.0.2.44', dns.getresource('meta.example.', A).address.to_s)

    trace, requests = delivery_trace(reply, 'meta.example.')
    assert_equal([['additional', 0, 'meta.example', 1, '192.0.2.44']], trace)
    assert_equal([['meta.example', A]], requests)
  end

  def test_breaking_enumeration_leaves_the_later_deliveries_unreported
    source, reply = build_packet(
      'order.example.',
      answer: [
        ['order.example.', 600, CNAME.new(Resolv::DNS::Name.create('terminal.example.'))],
        ['terminal.example.', 300, A.new('192.0.2.21')],
        ['terminal.example.', 300, A.new('192.0.2.22')],
      ],
      additional: [
        ['terminal.example.', 120, A.new('192.0.2.23')],
        ['extra.example.', 120, A.new('192.0.2.24')],
      ],
    )

    assert_equal([
      ['answer', 0, 'order.example', 5, 600, 'terminal.example'],
      ['answer', 1, 'terminal.example', 1, 300, '192.0.2.21'],
      ['answer', 2, 'terminal.example', 1, 300, '192.0.2.22'],
      ['additional', 0, 'terminal.example', 1, 120, '192.0.2.23'],
      ['additional', 1, 'extra.example', 1, 120, '192.0.2.24'],
    ], manifest(source))

    full_trace, requests = delivery_trace(reply, 'order.example.')
    assert_equal([
      ['answer', 1, 'terminal.example', 1, '192.0.2.21'],
      ['answer', 2, 'terminal.example', 1, '192.0.2.22'],
      ['additional', 0, 'terminal.example', 1, '192.0.2.23'],
    ], full_trace)
    assert_equal([['order.example', A]], requests)

    first_trace, = delivery_trace(reply, 'order.example.', limit: 1)
    assert_equal([['answer', 1, 'terminal.example', 1, '192.0.2.21']], first_trace)
    assert_equal([
      ['answer', 2, 'terminal.example', 1, '192.0.2.22'],
      ['additional', 0, 'terminal.example', 1, '192.0.2.23'],
    ], full_trace.drop(first_trace.length), 'records after the early break')

    dns = LocalReplyDNS.new(reply)
    assert_equal(['192.0.2.21', '192.0.2.22', '192.0.2.23'], dns.getaddresses('order.example.').map(&:to_s))
    assert_equal('192.0.2.21', dns.getaddress('order.example.').to_s)
    assert_equal('192.0.2.21', dns.getresource('order.example.', A).address.to_s)
  end
end
