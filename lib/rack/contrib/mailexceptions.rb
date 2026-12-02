# frozen_string_literal: true

require 'net/smtp'
require 'erb'

module Rack
  # Catches all exceptions raised from the app it wraps and
  # sends a useful email with the exception, stacktrace, and
  # contents of the environment.

  # use smtp
  #    use Rack::MailExceptions do |mail|
  #      mail.to 'oncall@example.com', 'backup@example.com'
  #      mail.smtp :address => 'mail.test.com', :user_name => 'test@test.com', :password => 'test'
  #    end
  # use sendmail
  #    use Rack::MailExceptions do |mail|
  #      mail.to 'test@gmail.com'
  #      mail.smtp false
  #    end
  #
  # Restrict the data made available to the emails with +scope+, provide a
  # custom +formatter+ (failures fall back to the built-in renderer, using the
  # same scoped data) and/or inject a +sender+ (any object responding to
  # +deliver+(message)) to avoid talking to a real SMTP server:
  #
  #    use Rack::MailExceptions do |mail|
  #      mail.to 'oncall@example.com'
  #      mail.scope do |exception, env|
  #        {
  #          :request_id    => env['HTTP_X_REQUEST_ID'],
  #          :error_class   => exception.class.name,
  #          :error_message => exception.message
  #        }
  #      end
  #      mail.formatter do |data, exception, env|
  #        "#{data[:error_class]} (#{data[:request_id]}): #{data[:error_message]}"
  #      end
  #      mail.sender MyMailSender.new
  #    end

  class MailExceptions
    attr_reader :config

    def initialize(app)
      @app = app
      @config = {
        :to        => [],
        :from      => ENV['USER'] || 'rack@localhost',
        :subject   => '[exception] %s',
        :smtp      => {
          :address        => 'localhost',
          :domain         => 'localhost',
          :port           => 25,
          :authentication => :login,
          :user_name      => nil,
          :password       => nil
        },
        :scope     => nil,
        :formatter => nil,
        :sender    => nil
      }
      @template = ERB.new(TEMPLATE)
      @test_mode = false
      yield self if block_given?
    end

    def call(env)
      status, headers, body =
        begin
          @app.call(env)
        rescue => boom
          send_notification boom, env
          raise
        end
      send_notification env['mail.exception'], env if env['mail.exception']
      [status, headers, body]
    end

    %w[from subject].each do |meth|
      define_method(meth) { |value| @config[meth.to_sym] = value }
    end

    # One or more recipients, e.g. the address(es) of the on-call rotation.
    def to(*addresses)
      @config[:to] ||= []
      @config[:to].concat(addresses.flatten)
    end

    # Limits the data exposed to the formatter and the fallback renderer.
    # The block receives the exception and the Rack env and must return a
    # Hash (or another object responding to +each_pair+).
    def scope(callable = nil, &block)
      @config[:scope] = callable || block
    end

    # Custom body formatter. The block receives the scoped data, the
    # exception and the Rack env. If it raises, the built-in renderer is
    # used with the very same scoped data.
    def formatter(callable = nil, &block)
      @config[:formatter] = callable || block
    end

    # Inject a sender, e.g. a test double. Any object responding to
    # +deliver+(message) works; the message Hash contains +:from+, +:to+,
    # +:subject+, +:body+ and +:exception+.
    def sender(callable = nil, &block)
      @config[:sender] = callable || block
    end

    def smtp(settings={})
      if settings
        @config[:smtp].merge! settings
      else
        @config[:smtp] = nil
      end
    end

    def enable_test_mode
      @test_mode = true
    end

    def disable_test_mode
      @test_mode = false
    end

  private
    # Runs the scope block (if configured) and returns the data that is
    # allowed to leave the middleware inside an email. Without a scope the
    # full env is exposed, preserving the original behavior.
    def scoped_data(exception, env)
      if config[:scope]
        config[:scope].call(exception, env)
      else
        env
      end
    end

    def render_body(data, exception, env)
      if config[:formatter]
        begin
          return config[:formatter].call(data, exception, env)
        rescue => formatter_error
          warn "Rack::MailExceptions formatter failed " \
               "(#{formatter_error.class}: #{formatter_error.message}); " \
               "falling back to the built-in renderer"
        end
      end

      if config[:scope]
        fallback_body(data, exception)
      else
        @template.result(binding)
      end
    end

    # Built-in fallback renderer. It only ever sees the scoped data, so a
    # broken custom formatter can never widen the data range on retry.
    def fallback_body(data, exception)
      lines = [
        "A #{exception.class} occurred: #{exception.message}",
        "",
        "===================================================================",
        "Scoped Data:",
        "===================================================================",
        ""
      ]
      data.each_pair do |key, value|
        lines << "  #{key}: #{value.inspect}"
      end
      if exception.respond_to?(:backtrace) && exception.backtrace
        lines.concat([
          "",
          "===================================================================",
          "Backtrace:",
          "===================================================================",
          ""
        ])
        lines.concat(exception.backtrace.map { |frame| "  #{frame}" })
      end
      lines.join("\n")
    end

    def build_message(exception, env)
      data = scoped_data(exception, env)
      {
        :from      => config[:from],
        :to        => config[:to],
        :subject   => config[:subject] % [exception.to_s],
        :body      => render_body(data, exception, env),
        :exception => exception
      }
    end

    def send_notification(exception, env)
      message = build_message(exception, env)

      if config[:sender]
        config[:sender].deliver(message)
      else
        deliver_with_mail(message, exception, env)
      end

      env['mail.sent'] = true
      message
    end

    # Default delivery through the `mail` gem. The gem is loaded lazily so
    # that injected senders keep working without it (e.g. offline tests).
    def deliver_with_mail(message, exception, env)
      require 'mail'

      mail = Mail.new
      mail.from = message[:from]
      mail.to = message[:to]
      mail.subject = message[:subject]
      mail.body = message[:body]
      mail.charset = "UTF-8"

      if @test_mode
        mail.delivery_method :test
      elsif config[:smtp]
        smtp = config[:smtp]
        # for backward compatibility, replace the :server key with :address
        address = smtp.delete :server
        smtp[:address] = address if address
        mail.delivery_method :smtp, smtp
      else
        mail.delivery_method :sendmail
      end

      mail.deliver!
      mail
    end

    # Kept for backward compatibility: builds a +Mail+ object directly.
    def generate_mail(exception, env)
      require 'mail'

      Mail.new({
        :from => config[:from],
        :to => config[:to],
        :subject => config[:subject] % [exception.to_s],
        :body => render_body(scoped_data(exception, env), exception, env),
        :charset => "UTF-8"
      })
    end

    def extract_body(env)
      if io = env['rack.input']
        io.rewind if io.respond_to?(:rewind)
        io.read
      end
    end

    TEMPLATE = (<<-'EMAIL').gsub(/^ {4}/, '')
    A <%= exception.class.to_s %> occured: <%= exception.to_s %>
    <% if body = extract_body(env) %>

    ===================================================================
    Request Body:
    ===================================================================

    <%= body.gsub(/^/, '  ') %>
    <% end %>

    ===================================================================
    Rack Environment:
    ===================================================================

      PID:                     <%= $$ %>
      PWD:                     <%= Dir.getwd %>

      <%= env.to_a.
        sort{|a,b| a.first <=> b.first}.
        map do |k,v|
          if k == 'HTTP_AUTHORIZATION' and v =~ /^Basic /
            v = 'Basic *filtered*'
         end
          "%-25s%p" % [k+':', v]
        end.
        join("\n  ") %>

    <% if exception.respond_to?(:backtrace) %>
    ===================================================================
    Backtrace:
    ===================================================================

      <%= exception.backtrace.join("\n  ") %>
    <% end %>
    EMAIL

  end
end
