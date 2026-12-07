# frozen_string_literal: false
require 'test/unit'
require 'uri/mailto'

class URI::TestMailTo < Test::Unit::TestCase
  def setup
    @u = URI::MailTo
  end

  def teardown
  end

  def uri_to_ary(uri)
    uri.class.component.collect {|c| uri.send(c)}
  end

  def test_build
    ok = []
    bad = []

    # RFC2368, 6. Examples
    # mailto:chris@example.com
    ok << ["mailto:chris@example.com"]
    ok[-1] << ["chris@example.com", nil]
    ok[-1] << {:to => "chris@example.com"}

    ok << ["mailto:foo+@example.com,bar@example.com"]
    ok[-1] << [["foo+@example.com", "bar@example.com"], nil]
    ok[-1] << {:to => "foo+@example.com,bar@example.com"}

    # mailto:infobot@example.com?subject=current-issue
    ok << ["mailto:infobot@example.com?subject=current-issue"]
    ok[-1] << ["infobot@example.com", ["subject=current-issue"]]
    ok[-1] << {:to => "infobot@example.com",
      :headers => ["subject=current-issue"]}

    # mailto:infobot@example.com?body=send%20current-issue
    ok << ["mailto:infobot@example.com?body=send%20current-issue"]
    ok[-1] << ["infobot@example.com", ["body=send%20current-issue"]]
    ok[-1] << {:to => "infobot@example.com",
      :headers => ["body=send%20current-issue"]}

    # mailto:infobot@example.com?body=send%20current-issue%0D%0Asend%20index
    ok << ["mailto:infobot@example.com?body=send%20current-issue%0D%0Asend%20index"]
    ok[-1] << ["infobot@example.com",
      ["body=send%20current-issue%0D%0Asend%20index"]]
    ok[-1] << {:to => "infobot@example.com",
      :headers => ["body=send%20current-issue%0D%0Asend%20index"]}

    # mailto:foobar@example.com?In-Reply-To=%3c3469A91.D10AF4C@example.com
    ok << ["mailto:foobar@example.com?In-Reply-To=%3c3469A91.D10AF4C@example.com"]
    ok[-1] << ["foobar@example.com",
      ["In-Reply-To=%3c3469A91.D10AF4C@example.com"]]
    ok[-1] << {:to => "foobar@example.com",
      :headers => ["In-Reply-To=%3c3469A91.D10AF4C@example.com"]}

    # mailto:majordomo@example.com?body=subscribe%20bamboo-l
    ok << ["mailto:majordomo@example.com?body=subscribe%20bamboo-l"]
    ok[-1] << ["majordomo@example.com", ["body=subscribe%20bamboo-l"]]
    ok[-1] << {:to => "majordomo@example.com",
      :headers => ["body=subscribe%20bamboo-l"]}

    # mailto:joe@example.com?cc=bob@example.com&body=hello
    ok << ["mailto:joe@example.com?cc=bob@example.com&body=hello"]
    ok[-1] << ["joe@example.com", ["cc=bob@example.com", "body=hello"]]
    ok[-1] << {:to => "joe@example.com",
      :headers => ["cc=bob@example.com", "body=hello"]}

    # mailto:?to=joe@example.com&cc=bob@example.com&body=hello
    ok << ["mailto:?to=joe@example.com&cc=bob@example.com&body=hello"]
    ok[-1] << [nil,
      ["to=joe@example.com", "cc=bob@example.com", "body=hello"]]
    ok[-1] << {:headers => ["to=joe@example.com",
	"cc=bob@example.com", "body=hello"]}

    # mailto:gorby%25kremvax@example.com
    ok << ["mailto:gorby%25kremvax@example.com"]
    ok[-1] << ["gorby%25kremvax@example.com", nil]
    ok[-1] << {:to => "gorby%25kremvax@example.com"}

    # mailto:unlikely%3Faddress@example.com?blat=foop
    ok << ["mailto:unlikely%3Faddress@example.com?blat=foop"]
    ok[-1] << ["unlikely%3Faddress@example.com", ["blat=foop"]]
    ok[-1] << {:to => "unlikely%3Faddress@example.com",
      :headers => ["blat=foop"]}

    # mailto:john@example.com?Subject=Ruby&Cc=jack@example.com
    ok << ["mailto:john@example.com?Subject=Ruby&Cc=jack@example.com"]
    ok[-1] << ['john@example.com', [['Subject', 'Ruby'], ['Cc', 'jack@example.com']]]
    ok[-1] << {:to=>"john@example.com", :headers=>[["Subject", "Ruby"], ["Cc", "jack@example.com"]]}

    # mailto:listman@example.com?subject=subscribe
    ok << ["mailto:listman@example.com?subject=subscribe"]
    ok[-1] << {:to => 'listman@example.com', :headers => [['subject', 'subscribe']]}
    ok[-1] << {:to => 'listman@example.com', :headers => [['subject', 'subscribe']]}

    # mailto:listman@example.com?subject=subscribe
    ok << ["mailto:listman@example.com?subject=subscribe"]
    ok[-1] << {:to => 'listman@example.com', :headers => { 'subject' => 'subscribe' }}
    ok[-1] << {:to => 'listman@example.com', :headers => 'subject=subscribe' }

    ok_all = ok.flatten.join("\0")

    # mailto:joe@example.com?cc=bob@example.com?body=hello   ; WRONG!
    bad << ["joe@example.com", ["cc=bob@example.com?body=hello"]]

    # mailto:javascript:alert()
    bad << ["javascript:alert()", []]

    # mailto:/example.com/    ; WRONG, not a mail address
    bad << ["/example.com/", []]

    # '=' which is in hname or hvalue is wrong.
    bad << ["foo@example.jp?subject=1+1=2", []]

    ok.each do |x|
      assert_equal(x[0], URI.parse(x[0]).to_s)
      assert_equal(x[0], @u.build(x[1]).to_s)
      assert_equal(x[0], @u.build(x[2]).to_s)
    end

    bad.each do |x|
      assert_raise(URI::InvalidURIError) {
        URI.parse(x)
      }
      assert_raise(URI::InvalidComponentError) {
	@u.build(x)
      }
    end

    assert_equal(ok_all, ok.flatten.join("\0"))
  end

  def test_initializer
    assert_raise(URI::InvalidComponentError) do
      URI::MailTo.new('mailto', 'sdmitry:bla', 'localhost', '2000', nil,
                      'joe@example.com', nil, nil, 'subject=Ruby')
    end
  end

  def test_check_to
    u = URI::MailTo.build(['joe@example.com', 'subject=Ruby'])

    # Valid emails
    u.to = 'a@valid.com'
    assert_equal(u.to, 'a@valid.com')

    # Intentionally allowed violations of RFC 5322
    u.to = 'a..a@valid.com'
    assert_equal(u.to, 'a..a@valid.com')

    u.to = 'hello.@valid.com'
    assert_equal(u.to, 'hello.@valid.com')

    u.to = '.hello@valid.com'
    assert_equal(u.to, '.hello@valid.com')

    # Invalid emails
    assert_raise(URI::InvalidComponentError) do
      u.to = '#1@mail.com'
    end

    assert_raise(URI::InvalidComponentError) do
      u.to = '@invalid.email'
    end

    # Invalid host emails
    assert_raise(URI::InvalidComponentError) do
      u.to = 'a@.invalid.email'
    end

    assert_raise(URI::InvalidComponentError) do
      u.to = 'a@invalid.email.'
    end

    assert_raise(URI::InvalidComponentError) do
      u.to = 'a@invalid..email'
    end

    assert_raise(URI::InvalidComponentError) do
      u.to = 'a@-invalid.email'
    end

    assert_raise(URI::InvalidComponentError) do
      u.to = 'a@invalid-.email'
    end

    assert_raise(URI::InvalidComponentError) do
      u.to = 'a@invalid.-email'
    end

    assert_raise(URI::InvalidComponentError) do
      u.to = 'a@invalid.email-'
    end

    u.to = 'a@'+'invalid'.ljust(63, 'd')+'.email'
    assert_raise(URI::InvalidComponentError) do
      u.to = 'a@'+'invalid'.ljust(64, 'd')+'.email'
    end

    u.to = 'a@invalid.'+'email'.rjust(63, 'e')
    assert_raise(URI::InvalidComponentError) do
      u.to = 'a@invalid.'+'email'.rjust(64, 'e')
    end
  end

  def test_email_regexp
    re = URI::MailTo::EMAIL_REGEXP

    repeat = 10
    longlabel = '.' + 'invalid'.ljust(63, 'd')
    endlabel = ''
    seq = (1..3).map {|i| 10**i}
    rehearsal = 10
    pre = ->(n) {'a@invalid' + longlabel*(n) + endlabel}
    assert_linear_performance(seq, rehearsal: rehearsal, pre: pre) do |to|
      repeat.times {re =~ to or flunk}
    end
    endlabel = '.' + 'email'.rjust(64, 'd')
    assert_linear_performance(seq, rehearsal: rehearsal, pre: pre) do |to|
      repeat.times {re =~ to and flunk}
    end
  end

  def test_to_s
    u = URI::MailTo.build([nil, 'subject=Ruby'])

    u.send(:set_to, nil)
    assert_equal('mailto:?subject=Ruby', u.to_s)

    u.fragment = 'test'
    assert_equal('mailto:?subject=Ruby#test', u.to_s)
  end

  def test_to_mailtext
    results = []
    results << ["To: ruby-list@ruby-lang.org\nSubject: subscribe\n\n\n"]
    results[-1] << { to: 'ruby-list@ruby-lang.org', headers: { 'subject' => 'subscribe' } }

    results << ["To: ruby-list@ruby-lang.org\n\nBody\n"]
    results[-1] << { to: 'ruby-list@ruby-lang.org', headers: { 'body' => 'Body' } }

    results << ["To: ruby-list@ruby-lang.org, cc@ruby-lang.org\n\n\n"]
    results[-1] << { to: 'ruby-list@ruby-lang.org', headers: { 'to' => 'cc@ruby-lang.org' } }

    results.each do |expected, params|
      u = URI::MailTo.build(params)
      assert_equal(expected, u.to_mailtext)
    end

    u = URI.parse('mailto:ruby-list@ruby-lang.org?Subject=subscribe&cc=myaddr')
    assert_equal "To: ruby-list@ruby-lang.org\nSubject: subscribe\nCc: myaddr\n\n\n",
      u.to_mailtext
  end

  def test_select
    u = URI.parse('mailto:joe@example.com?cc=bob@example.com&body=hello')
    assert_equal(uri_to_ary(u), u.select(*u.component))
    assert_raise(ArgumentError) do
      u.select(:scheme, :host, :not_exist, :port)
    end
  end

  # A subject as it appears in a mailto link, encoded for a header value.
  def encoded_subject(value)
    value.b.gsub(/[^!$'()*+,\-.0-9:;@A-Z_a-z~]|%(?!\h\h)/n) do |char|
      char.bytes.map { |byte| '%%%02X' % byte }.join
    end
  end

  # Builds the same link through the string entry point and through the
  # component entry point.  The string carries encoded header values; the
  # component entry point receives the raw text and must encode it itself.
  def equivalent_links(to, pairs)
    query = pairs.collect { |name, value| "#{name}=#{encoded_subject(value)}" }.join('&')
    string_uri = URI.parse("mailto:#{to}?#{query}")
    built_uri = URI::MailTo.build([to, pairs])
    [string_uri, built_uri]
  end

  def test_decode_header_value_once
    assert_equal '反馈 100%', URI::MailTo.decode_header_value('%E5%8F%8D%E9%A6%88%20100%25')
    # A plus is literal text in a header, not a form-data space.
    assert_equal 'A+B', URI::MailTo.decode_header_value('A+B')
    # A literal percent that is not a valid escape is kept as text.
    assert_equal '100%', URI::MailTo.decode_header_value('100%')
    # Decoding is exactly one pass: the decoded '%' stays plain.
    assert_equal '100%', URI::MailTo.decode_header_value('100%25')
    # The input is not modified.
    encoded = '%E5%8F%8D%E9%A6%88%20100%25'.dup
    URI::MailTo.decode_header_value(encoded)
    assert_equal '%E5%8F%8D%E9%A6%88%20100%25', encoded
  end

  def test_outbound_view_same_name_same_value
    subject = '反馈 100% done'
    [
      [['Subject', subject], ['subject', subject]],
      [['SUBJECT', subject], ['Subject', subject]],
    ].each do |pairs|
      string_uri, built_uri = equivalent_links('support@example.test', pairs)

      [string_uri, built_uri].each do |uri|
        view = uri.outbound_view
        assert_equal subject, view[:subject]
        assert_equal false, view[:ambiguous]
        assert_equal pairs.collect(&:first), view[:subject_names]
        assert view[:mailto]

        reread = URI.parse(view[:mailto])
        assert_equal subject, reread.outbound_view[:subject]
        assert_equal [], reread.headers.collect { |name, _| name } - ['subject']
        assert_equal '', reread.to
      end
    end
  end

  def test_outbound_view_same_name_different_values
    subject_one = '反馈 100%'
    subject_two = 'Another subject'
    pairs = [['Subject', subject_one], ['subject', subject_two]]
    string_uri, built_uri = equivalent_links('support@example.test', pairs)

    [string_uri, built_uri].each do |uri|
      view = uri.outbound_view
      assert_nil view[:subject]
      assert_equal true, view[:ambiguous]
      assert_equal ['Subject', 'subject'], view[:subject_names]
      assert_nil view[:mailto]
      assert_nil uri.to_outbound_s
    end
  end

  def test_outbound_view_without_approved_subject
    pairs = [['body', '内部正文 100%'], ['cc', 'observer@example.test']]
    string_uri, built_uri = equivalent_links('support@example.test', pairs)

    [string_uri, built_uri].each do |uri|
      view = uri.outbound_view
      assert_nil view[:subject]
      assert_equal false, view[:ambiguous]
      assert_equal [], view[:subject_names]
      assert_nil view[:mailto]
      # The body and other headers stay out of the outbound representation.
      assert_equal 'body', uri.headers[0][0]
      assert_equal 'cc', uri.headers[1][0]
    end
  end

  def test_outbound_view_does_not_modify_original
    pairs = [['Subject', '反馈 100%'], ['subject', '反馈 100%'],
             ['body', '正文'], ['cc', 'observer@example.test']]
    string_uri, built_uri = equivalent_links('support@example.test', pairs)

    [string_uri, built_uri].each do |uri|
      before_string = uri.to_s.dup
      before_to = uri.to.dup
      before_headers = uri.headers.collect { |name, value| [name.dup, value.dup] }
      before_mailtext = uri.to_mailtext.dup

      first = uri.outbound_view
      second = uri.outbound_view
      assert_equal first, second

      assert_equal before_string, uri.to_s
      assert_equal before_to, uri.to
      assert_equal before_headers, uri.headers
      assert_equal before_mailtext, uri.to_mailtext
    end
  end

  def test_outbound_text_is_not_reinterpreted
    subject = 'a = b & c: 100%'
    string_uri, built_uri = equivalent_links('support@example.test', [['subject', subject]])

    [string_uri, built_uri].each do |uri|
      outbound = uri.to_outbound_s
      assert outbound.start_with?('mailto:?subject=')
      reparse = URI.parse(outbound)
      assert_equal 1, reparse.headers.size
      assert_equal 'subject', reparse.headers[0][0]
      assert_equal subject, reparse.outbound_view[:subject]
      assert_equal subject, reparse.mailto_headers[0][1]
      # The decoded text is not split into another name/value pair.
      assert_equal "To: \nSubject: #{subject}\n\n\n", reparse.to_mailtext
    end
  end

  def test_outbound_view_escapes_decoded_text_once
    # The value decodes to "100%25" (a literal percent followed by digits).
    # Re-serializing it for the outbound link must escape that percent again,
    # so a second read returns the same text instead of decoding it further.
    built = URI::MailTo.build(['support@example.test', [['subject', '100%2525']]])
    assert_equal '100%25', built.outbound_view[:subject]
    outbound = built.to_outbound_s
    assert_equal 'mailto:?subject=100%2525', outbound
    assert_equal '100%25', URI.parse(outbound).outbound_view[:subject]
  end

  def test_component_build_treats_values_as_text
    plain = URI::MailTo.build(['support@example.test', [['subject', '反馈 100%']]])
    assert_equal '反馈 100%', plain.outbound_view[:subject]
    assert_equal 'mailto:support@example.test?subject=%E5%8F%8D%E9%A6%88%20100%25', plain.to_s
    # The string form is already encoded, so it is taken as written.
    encoded = URI::MailTo.build(['support@example.test', 'subject=%E5%8F%8D%E9%A6%88%20100%25'])
    assert_equal '反馈 100%', encoded.outbound_view[:subject]
    assert_equal plain.to_s, encoded.to_s
  end

  def test_component_build_accepts_encoded_values
    plain = URI::MailTo.build(['support@example.test', [['subject', '反馈 100%']]])
    encoded = URI::MailTo.build(['support@example.test', [['subject', '%E5%8F%8D%E9%A6%88%20100%25']]])
    assert_equal '反馈 100%', plain.outbound_view[:subject]
    assert_equal '反馈 100%', encoded.outbound_view[:subject]
    assert_equal plain.to_s, encoded.to_s
  end

  def test_outbound_view_approved_name
    uri = URI.parse('mailto:support@example.test?Subject=One&body=body')
    view = uri.outbound_view('Subject')
    assert_equal 'One', view[:subject]
    assert_equal false, view[:ambiguous]
    assert_equal ['Subject'], view[:subject_names]

    missing = URI.parse('mailto:support@example.test?body=body')
    assert_nil missing.outbound_view('Subject')[:subject]
  end
end
