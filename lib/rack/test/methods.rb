# frozen_string_literal: true

require 'forwardable'

module Rack
  module Test
    # This module serves as the primary integration point for using Rack::Test
    # in a testing environment. It depends on an app method being defined in the
    # same context, and provides the Rack::Test API methods (see Rack::Test::Session
    # for their documentation). It defines the following methods that are delegated
    # to the current session: :request, :get, :post, :put, :patch, :delete, :options,
    # :head, :custom_request, :follow_redirect!, :header, :env, :set_cookie,
    # :clear_cookies, :authorize, :basic_authorize, :last_response, and :last_request.
    #
    # Example:
    #
    #   class HomepageTest < Test::Unit::TestCase
    #     include Rack::Test::Methods
    #
    #     def app
    #       MyApp
    #     end
    #   end
    module Methods
      extend Forwardable

      # Return the existing session with the given name, or a new
      # rack session.  Always use a new session if name is nil.
      def rack_test_session(name = :default) # :nodoc:
        return build_rack_test_session(name) unless name

        @_rack_test_sessions ||= {}
        @_rack_test_sessions[name] ||= build_rack_test_session(name)
      end

      # For backwards compatibility with older rack-test versions.
      alias rack_mock_session rack_test_session # :nodoc:

      # Create a new Rack::Test::Session for #app.
      def build_rack_test_session(_name) # :nodoc:
        if respond_to?(:build_rack_mock_session, true)
          # Backwards compatibility for capybara
          build_rack_mock_session
        else
          if respond_to?(:default_host)
            Session.new(app, default_host)
          else
            Session.new(app)
          end
        end
      end

      # Return the currently actively session.  This is the session to
      # which the delegated methods are sent.
      def current_session
        @_rack_test_current_session ||= rack_test_session
      end

      # Create a new session (or reuse an existing session with the given name),
      # and make it the current session for the given block.
      def with_session(name)
        session = _rack_test_current_session
        yield(@_rack_test_current_session = rack_test_session(name))
      ensure
        @_rack_test_current_session = session
      end

      # Declare a principal that can later be selected with #with_principal.
      # A principal carries both identity channels Rack applications commonly
      # use: request headers and cookies. Declaring it here states both
      # channels once, and selecting it applies them together.
      #
      #   principal :admin, headers: {'Authorization' => 'Bearer admin-token'},
      #     cookies: {'session' => 'admin-cookie'}
      #   principal :member, headers: {'Authorization' => 'Bearer member-token'}
      #   principal :anonymous
      #
      # Calling it again with the same name returns the existing principal.
      # :anonymous is never a real identity and always resolves to the
      # anonymous principal.
      def principal(name, headers: {}, cookies: nil)
        key = principal_key(name)
        @_rack_test_principals ||= {}
        @_rack_test_principals[key] ||= Principal.new(key, headers: headers, cookies: cookies)
      end

      # Use the given principal for the block, switching request headers and
      # cookies together. Headers passed to this method apply only for the
      # block, so a header that must be valid for a single request is removed
      # before another principal is used.
      #
      # A name declared through #principal is applied as a declared principal:
      # its headers and cookies replace whatever the session held before.
      # A name that already has a named session keeps that session's own login,
      # and any headers given here apply just for the block. Selecting the
      # anonymous principal clears identity headers and cookies, but the named
      # session itself is kept so it can be selected again.
      #
      #   with_principal(:admin) { get '/whoami' }
      #
      #   with_principal(:member, headers: {'X-Trace' => 'one-request'}) do
      #     get '/whoami'
      #   end
      #
      #   with_principal(:anonymous) { get '/whoami' }
      #
      # The block is given the session in use, and the current session is
      # restored afterwards.
      def with_principal(name, headers: {})
        key = principal_key(name)
        declared = (@_rack_test_principals ||= {})[key]
        existing_session = !key.nil? && (@_rack_test_sessions ||= {}).key?(key)
        session = principal_session(key)
        previous_session = _rack_test_current_session

        @_rack_test_current_session = session
        if declared && declared.anonymous?
          session.with_principal(declared) do
            session.with_headers(headers) { yield(session) }
          end
        elsif declared
          session.with_principal(declared.with(headers: headers)) { yield(session) }
        elsif existing_session
          # A session created with #with_session keeps its own login; the
          # extra headers apply only for the block.
          session.with_headers(headers) { yield(session) }
        else
          # An undeclared name still gets a stable session of its own, so
          # cookies issued in its block are not shared with other principals.
          session.with_principal(Principal.new(key)) do
            session.with_headers(headers) { yield(session) }
          end
        end
      ensure
        @_rack_test_current_session = previous_session
      end

      # Return the session used for the given principal. Anonymous requests
      # use a dedicated session, so no named principal's login is sent with
      # them.
      def principal_session(name)
        key = principal_key(name)
        return rack_test_session(key) unless key.nil?

        @_rack_test_anonymous_session ||= build_rack_test_session(nil)
      end

      def_delegators(:current_session,
        :request,
        :get,
        :post,
        :put,
        :patch,
        :delete,
        :options,
        :head,
        :custom_request,
        :follow_redirect!,
        :header,
        :env,
        :set_cookie,
        :clear_cookies,
        :authorize,
        :basic_authorize,
        :last_response,
        :last_request,
        :switch_principal,
        :switch_to_anonymous,
      )

      private

      # Normalize a principal name so strings and symbols select the same
      # principal, and nil/false/:anonymous select the anonymous principal.
      def principal_key(name)
        return nil if name.nil? || name == false
        key = name.respond_to?(:to_sym) ? name.to_sym : name
        key == :anonymous ? nil : key
      end

      # Private accessor to avoid uninitialized instance variable warning in Ruby 2.*
      attr_accessor :_rack_test_current_session
      private :_rack_test_current_session
    end
  end
end
