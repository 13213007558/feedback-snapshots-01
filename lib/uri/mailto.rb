# frozen_string_literal: false
# = uri/mailto.rb
#
# Author:: Akira Yamada <akira@ruby-lang.org>
# License:: You can redistribute it and/or modify it under the same term as Ruby.
#
# See URI for general documentation
#

require_relative 'generic'

module URI

  #
  # RFC6068, the mailto URL scheme.
  #
  class MailTo < Generic
    include RFC2396_REGEXP

    # A Default port of nil for URI::MailTo.
    DEFAULT_PORT = nil

    # An Array of the available components for URI::MailTo.
    COMPONENT = [ :scheme, :to, :headers ].freeze

    # :stopdoc:
    #  "hname" and "hvalue" are encodings of an RFC 822 header name and
    #  value, respectively. As with "to", all URL reserved characters must
    #  be encoded.
    #
    #  "#mailbox" is as specified in RFC 822 [RFC822]. This means that it
    #  consists of zero or more comma-separated mail addresses, possibly
    #  including "phrase" and "comment" components. Note that all URL
    #  reserved characters in "to" must be encoded: in particular,
    #  parentheses, commas, and the percent sign ("%"), which commonly occur
    #  in the "mailbox" syntax.
    #
    #  Within mailto URLs, the characters "?", "=", "&" are reserved.

    # Decodes one header (or recipient) value exactly once.
    #
    # In a mailto header value a plus is ordinary text, and only percent
    # escapes denote special characters.  A '%' that does not begin a valid
    # two-hex-digit escape is kept literally, as it can appear in older
    # links.  The input string is never modified, and the result is not fed
    # into a second decoding pass.
    def self.decode_header_value(value)
      string = value.to_s
      return string.dup if string.empty?

      string.gsub(/%\h\h/) { |escape| URI::TBLDECWWWCOMP_[escape] }.force_encoding(Encoding::UTF_8)
    end
    # :startdoc:

    # ; RFC 6068
    # hfields      = "?" hfield *( "&" hfield )
    # hfield       = hfname "=" hfvalue
    # hfname       = *qchar
    # hfvalue      = *qchar
    # qchar        = unreserved / pct-encoded / some-delims
    # some-delims  = "!" / "$" / "'" / "(" / ")" / "*"
    #              / "+" / "," / ";" / ":" / "@"
    #
    # ; RFC3986
    # unreserved   = ALPHA / DIGIT / "-" / "." / "_" / "~"
    # pct-encoded  = "%" HEXDIG HEXDIG
    HEADER_REGEXP  = /\A(?<hfield>(?:%\h\h|[!$'-.0-;@-Z_a-z~])*=(?:%\h\h|[!$'-.0-;@-Z_a-z~])*)(?:&\g<hfield>)*\z/
    # practical regexp for email address
    # https://html.spec.whatwg.org/multipage/input.html#valid-e-mail-address
    EMAIL_REGEXP = /\A[a-zA-Z0-9.!\#$%&'*+\/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*\z/
    # :startdoc:

    #
    # == Description
    #
    # Creates a new URI::MailTo object from components, with syntax checking.
    #
    # Components can be provided as an Array or Hash. If an Array is used,
    # the components must be supplied as <code>[to, headers]</code>.
    #
    # If a Hash is used, the keys are the component names preceded by colons.
    #
    # The headers can be supplied as a pre-encoded string, such as
    # <code>"subject=subscribe&cc=address"</code>, or as an Array of Arrays
    # like <code>[['subject', 'subscribe'], ['cc', 'address']]</code>.
    #
    # Examples:
    #
    #    require 'uri'
    #
    #    m1 = URI::MailTo.build(['joe@example.com', 'subject=Ruby'])
    #    m1.to_s  # => "mailto:joe@example.com?subject=Ruby"
    #
    #    m2 = URI::MailTo.build(['john@example.com', [['Subject', 'Ruby'], ['Cc', 'jack@example.com']]])
    #    m2.to_s  # => "mailto:john@example.com?Subject=Ruby&Cc=jack@example.com"
    #
    #    m3 = URI::MailTo.build({:to => 'listman@example.com', :headers => [['subject', 'subscribe']]})
    #    m3.to_s  # => "mailto:listman@example.com?subject=subscribe"
    #
    def self.build(args)
      tmp = Util.make_components_hash(self, args)

      case tmp[:to]
      when Array
        tmp[:opaque] = tmp[:to].join(',')
      when String
        tmp[:opaque] = tmp[:to].dup
      else
        tmp[:opaque] = ''
      end

      if tmp[:headers]
        query =
          case tmp[:headers]
          when Array
            tmp[:headers].collect { |x|
              if x.kind_of?(Array)
                encode_header(x[0], x[1..-1].join)
              else
                x.to_s
              end
            }.join('&')
          when Hash
            tmp[:headers].collect { |h,v|
              encode_header(h, v)
            }.join('&')
          else
            tmp[:headers].to_s
          end
        unless query.empty?
          tmp[:opaque] << '?' << query
        end
      end

      super(tmp)
    end

    #
    # == Description
    #
    # Creates a new URI::MailTo object from generic URL components with
    # no syntax checking.
    #
    # This method is usually called from URI::parse, which checks
    # the validity of each component.
    #
    def initialize(*arg)
      super(*arg)

      @to = nil
      @headers = []

      # The RFC3986 parser does not normally populate opaque
      @opaque = "?#{@query}" if @query && !@opaque

      unless @opaque
        raise InvalidComponentError,
          "missing opaque part for mailto URL"
      end
      to, header = @opaque.split('?', 2)
      # allow semicolon as a addr-spec separator
      # http://support.microsoft.com/kb/820868
      unless /\A(?:[^@,;]+@[^@,;]+(?:\z|[,;]))*\z/ =~ to
        raise InvalidComponentError,
          "unrecognised opaque part for mailtoURL: #{@opaque}"
      end

      if arg[10] # arg_check
        self.to = to
        self.headers = header
      else
        set_to(to)
        set_headers(header)
      end
    end

    # The primary e-mail address of the URL, as a String.
    attr_reader :to

    # E-mail headers set by the URL, as an Array of Arrays.
    attr_reader :headers

    # Checks the to +v+ component.
    def check_to(v)
      return true unless v
      return true if v.size == 0

      v.split(/[,;]/).each do |addr|
        # check url safety as path-rootless
        if /\A(?:%\h\h|[!$&-.0-;=@-Z_a-z~])*\z/ !~ addr
          raise InvalidComponentError,
            "an address in 'to' is invalid as URI #{addr.dump}"
        end

        # check addr-spec
        # don't s/\+/ /g
        addr.gsub!(/%\h\h/, URI::TBLDECWWWCOMP_)
        if EMAIL_REGEXP !~ addr
          raise InvalidComponentError,
            "an address in 'to' is invalid as uri-escaped addr-spec #{addr.dump}"
        end
      end

      true
    end
    private :check_to

    # Private setter for to +v+.
    def set_to(v)
      @to = v
    end
    protected :set_to

    # Setter for to +v+.
    def to=(v)
      check_to(v)
      set_to(v)
      v
    end

    # Checks the headers +v+ component against either
    # * HEADER_REGEXP
    def check_headers(v)
      return true unless v
      return true if v.size == 0
      if HEADER_REGEXP !~ v
        raise InvalidComponentError,
          "bad component(expected opaque component): #{v}"
      end

      true
    end
    private :check_headers

    # Private setter for headers +v+.
    def set_headers(v)
      @headers = []
      if v
        v.split('&').each do |x|
          @headers << x.split(/=/, 2)
        end
      end
    end
    protected :set_headers

    # Setter for headers +v+.
    def headers=(v)
      check_headers(v)
      set_headers(v)
      v
    end

    # Constructs String from URI.
    def to_s
      @scheme + ':' +
        if @to
          @to
        else
          ''
        end +
        if @headers.size > 0
          '?' + @headers.collect{|x| x.join('=')}.join('&')
        else
          ''
        end +
        if @fragment
          '#' + @fragment
        else
          ''
        end
    end

    # Returns the RFC822 e-mail text equivalent of the URL, as a String.
    #
    # Example:
    #
    #   require 'uri'
    #
    #   uri = URI.parse("mailto:ruby-list@ruby-lang.org?Subject=subscribe&cc=myaddr")
    #   uri.to_mailtext
    #   # => "To: ruby-list@ruby-lang.org\nSubject: subscribe\nCc: myaddr\n\n\n"
    #
    def to_mailtext
      to = self.class.decode_header_value(@to)
      head = ''
      body = ''
      @headers.each do |x|
        case x[0]
        when 'body'
          body = self.class.decode_header_value(x[1])
        when 'to'
          to << ', ' + self.class.decode_header_value(x[1])
        else
          head << self.class.decode_header_value(x[0]).capitalize + ': ' +
            self.class.decode_header_value(x[1])  + "\n"
        end
      end

      "To: #{to}
#{head}
#{body}
"
    end
    alias to_rfc822text to_mailtext

    # Returns an array of e-mail headers, derived from the URL, as an Array
    # of Arrays whose values are decoded once with {.decode_header_value}.
    #
    # Header names are returned as registered, so callers that need
    # case-insensitive matching (as e-mail does) can apply it themselves.
    # This does not modify the URI.
    def mailto_headers
      @headers.collect { |name, value| [name.dup, self.class.decode_header_value(value)] }
    end

    #
    # == Description
    #
    # Returns an optional outbound representation of this mailto URL, suitable
    # for a status page, as a Hash:
    #
    # * +subject+ -- the one approved subject value, decoded once, or +nil+
    #   when no approved header is present or when the values conflict;
    # * +ambiguous+ -- true when more than one distinct subject value was
    #   registered, so no single value can be published;
    # * +subject_names+ -- the registered header names that supplied a
    #   subject, in their original order;
    # * +mailto+ -- a re-parseable mailto string carrying just that approved
    #   subject, or +nil+ when no single subject can be published.
    #
    # The approved header name defaults to "subject" and is matched
    # case-insensitively: "Subject", "SUBJECT" and "subject" are the same
    # header, as they are in e-mail.  Several entries with the same decoded
    # value approve that value regardless of construction order.  Several
    # entries with different values make the result ambiguous; the value is
    # withheld instead of choosing the first one.
    #
    # The hash never includes the contacts, the body, or any other header.
    # It is computed from decoded copies, so reading it does not modify this
    # URI and can be repeated.  The original object keeps serializing the
    # complete mail through #to_s and #to_mailtext.
    #
    # The outbound string contains no recipient and no body, so parsing it
    # returns only the approved subject.  It is percent-encoded for a
    # mailto header value, and therefore decodes to the same value on a
    # second read without treating that text as another field.
    #
    def outbound_view(approved_name = 'subject')
      approved = approved_name.to_s
      names = []
      values = []

      @headers.each do |name, value|
        if name.to_s.casecmp?(approved)
          names << name.dup
          values << self.class.decode_header_value(value)
        end
      end

      if names.empty?
        return {:subject => nil, :ambiguous => false,
                :subject_names => [], :mailto => nil}
      end

      if values.uniq.size > 1
        {:subject => nil, :ambiguous => true,
         :subject_names => names, :mailto => nil}
      else
        subject = values.first
        {:subject => subject, :ambiguous => false,
         :subject_names => names,
         :mailto => 'mailto:?' + self.class.encode_outbound_header(approved, subject)}
      end
    end

    # Returns the outbound representation (see {#outbound_view}) as a
    # re-parseable mailto string, or +nil+ when no single approved subject
    # can be published.
    def to_outbound_s(approved_name = 'subject')
      outbound_view(approved_name)[:mailto]
    end

    # Encodes a header name/value pair supplied as components.
    #
    # Component values may be plain text or already percent-encoded text.  A
    # valid existing percent escape is kept as an escape; every other byte
    # outside the header literal set is escaped.  A literal percent that is
    # not a valid escape is therefore kept as text rather than re-read.
    def self.encode_header(name, value)
      "#{escape_header_text(name.to_s, true)}=#{escape_header_text(value.to_s, true)}"
    end

    # Encodes a header name/value pair for an outbound link.  The value is
    # decoded text, so every percent sign is escaped and the result cannot
    # be mistaken for a further escape or another field.
    def self.encode_outbound_header(name, value)
      "#{escape_header_text(name.to_s, false)}=#{escape_header_text(value.to_s, false)}"
    end

    def self.escape_header_text(text, keep_escapes = false)
      regexp = if keep_escapes
                 /(?:%(?!\h\h)|[^!$'()*+,\-.0-9:;@A-Z_a-z~%])/n
               else
                 /[^!$'()*+,\-.0-9:;@A-Z_a-z~]/n
               end
      text.b.gsub(regexp) do |char|
        char.bytes.map { |byte| '%%%02X' % byte }.join
      end.force_encoding(Encoding::US_ASCII)
    end
    private_class_method :escape_header_text
  end

  register_scheme 'MAILTO', MailTo
end
