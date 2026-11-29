# frozen_string_literal: true
require "spec_helper"
require "rack"
require "securerandom"

module SecureHeaders
  # End-to-end acceptance checks: the CSP declaration that a rendered response
  # actually emits must agree with the final Content-Security-Policy header
  # produced for that same request. Assertions are driven by real responses and
  # by the nonce selected inside the rendered page, never by assumptions about
  # the global default configuration.
  #
  # A single in-process Rack application serves two render timings:
  #   * /page   - a regular page that installs a per-request CSP override
  #   * /widget - a deferred widget that inherits a shared named-append preset
  module RenderingAgreementSupport
    class RenderingAgreementError < StandardError; end

    PAGE_PRESET_HOST = "page-cdn.example"
    WIDGET_PRESET_HOST = "widget-cdn.example"
    CSP_HEADER = ContentSecurityPolicyConfig::HEADER_NAME

    module_function

    # Returns markup carrying the request's real script nonce, obtained through
    # the production entry point used by controllers and view helpers.
    def render_nonce_tag(request, code)
      nonce = SecureHeaders.content_security_policy_script_nonce(request)
      %(<html><body><script nonce="#{nonce}">console.log(#{code})</script></body></html>)
    end

    # Builds the Rack service. Flags let a test wire up one of the two presets
    # incorrectly so the acceptance assertions can be proven to detect it.
    def build_app(widget_uses_page_preset: false, nonces_cross_wired: false)
      render_nonce_tag = method(:render_nonce_tag)

      Rack::Builder.new do
        use SecureHeaders::Middleware
        run lambda { |env|
          request = Rack::Request.new(env)

          case request.path_info
          when "/page"
            # Regular page: an explicit, request-scoped security override.
            SecureHeaders.override_content_security_policy_directives(
              request, script_src: [RenderingAgreementSupport::PAGE_PRESET_HOST]
            )
            body = render_nonce_tag.call(request, 1)
          when "/widget"
            # Deferred widget: inherits a shared, reusable preset.
            preset = widget_uses_page_preset ? :page_preset : :widget_preset
            SecureHeaders.use_content_security_policy_named_append(request, preset)
            own_nonce = SecureHeaders.content_security_policy_script_nonce(request)

            if nonces_cross_wired
              page_request = Rack::Request.new(Rack::MockRequest.env_for("/page"))
              SecureHeaders.override_content_security_policy_directives(
                page_request, script_src: [RenderingAgreementSupport::PAGE_PRESET_HOST]
              )
              rendered_nonce = SecureHeaders.content_security_policy_script_nonce(page_request)
            else
              rendered_nonce = own_nonce
            end

            body = %(<html><body><script nonce="#{rendered_nonce}">console.log(2)</script></body></html>)
          else
            next [404, {}, ["not found"]]
          end

          [200, { "content-type" => "text/html" }, [body]]
        }
      end.to_app
    end

    def script_src_tokens(csp_header)
      directive = csp_header.split(";").find { |part| part.strip.start_with?("script-src") }
      raise RenderingAgreementError, "no script-src directive in #{csp_header.inspect}" unless directive

      directive.strip.split(/\s+/).drop(1)
    end

    def body_nonce(body)
      match = body.match(/<script[^>]*\snonce="([^"]+)"/)
      raise RenderingAgreementError, "no nonced script tag rendered in #{body.inspect}" unless match

      match[1]
    end
  end

  describe "rendered nonce / final security header agreement" do
    include RenderingAgreementSupport

    # The shared acceptance routine. It only trusts the real response object and
    # the nonce selected by the rendered page. It raises if the emitted
    # declaration does not line up with the final security header.
    def assert_declaration_agrees_with_header(response, expected_preset_host)
      expect(response.status).to eq(200)

      csp_header = response.headers[RenderingAgreementSupport::CSP_HEADER]
      expect(csp_header).not_to be_nil

      tokens = RenderingAgreementSupport.script_src_tokens(csp_header)
      rendered_nonce = RenderingAgreementSupport.body_nonce(response.body)
      header_nonce_token = "'nonce-#{rendered_nonce}'"

      unless tokens.include?(header_nonce_token)
        raise RenderingAgreementSupport::RenderingAgreementError,
              "rendered nonce #{header_nonce_token.inspect} is absent from final header #{csp_header.inspect}"
      end

      unless tokens.include?(expected_preset_host)
        raise RenderingAgreementSupport::RenderingAgreementError,
              "expected preset host #{expected_preset_host.inspect} missing from #{csp_header.inspect}"
      end

      foreign_host = expected_preset_host == RenderingAgreementSupport::PAGE_PRESET_HOST ?
        RenderingAgreementSupport::WIDGET_PRESET_HOST : RenderingAgreementSupport::PAGE_PRESET_HOST
      if tokens.include?(foreign_host)
        raise RenderingAgreementSupport::RenderingAgreementError,
              "foreign preset host #{foreign_host.inspect} leaked into #{csp_header.inspect}"
      end

      { tokens: tokens, nonce: rendered_nonce }
    end

    before do
      reset_config
      Configuration.default do |config|
        config.csp = {
          default_src: %w('self'),
          script_src: %w('self'),
          style_src: %w('self')
        }
      end

      # Shared presets the deferred widget (and, when misconfigured, the page)
      # inherit from.
      Configuration.named_append(:widget_preset) do |_request|
        { script_src: [RenderingAgreementSupport::WIDGET_PRESET_HOST] }
      end
      Configuration.named_append(:page_preset) do |_request|
        { script_src: [RenderingAgreementSupport::PAGE_PRESET_HOST] }
      end
    end

    let(:service) { Rack::MockRequest.new(RenderingAgreementSupport.build_app) }

    it "makes the regular page's rendered nonce match its final header" do
      result = assert_declaration_agrees_with_header(
        service.get("/page"), RenderingAgreementSupport::PAGE_PRESET_HOST
      )

      expect(result[:tokens]).to include("'nonce-#{result[:nonce]}'")
    end

    it "makes the deferred widget's rendered nonce match its inherited preset header" do
      result = assert_declaration_agrees_with_header(
        service.get("/widget"), RenderingAgreementSupport::WIDGET_PRESET_HOST
      )

      expect(result[:tokens]).to include("'nonce-#{result[:nonce]}'")
    end

    it "keeps the two render timings on independent, per-request nonces and presets" do
      page_response = service.get("/page")
      widget_response = service.get("/widget")

      page = assert_declaration_agrees_with_header(
        page_response, RenderingAgreementSupport::PAGE_PRESET_HOST
      )
      widget = assert_declaration_agrees_with_header(
        widget_response, RenderingAgreementSupport::WIDGET_PRESET_HOST
      )

      expect(page[:nonce]).not_to eq(widget[:nonce])

      page_tokens = RenderingAgreementSupport.script_src_tokens(
        page_response.headers[RenderingAgreementSupport::CSP_HEADER]
      )
      widget_tokens = RenderingAgreementSupport.script_src_tokens(
        widget_response.headers[RenderingAgreementSupport::CSP_HEADER]
      )
      expect(widget_tokens).not_to include("'nonce-#{page[:nonce]}'")
      expect(page_tokens).not_to include("'nonce-#{widget[:nonce]}'")
    end

    it "mints a fresh nonce for every request to the same render timing" do
      first = assert_declaration_agrees_with_header(
        service.get("/page"), RenderingAgreementSupport::PAGE_PRESET_HOST
      )
      second = assert_declaration_agrees_with_header(
        service.get("/page"), RenderingAgreementSupport::PAGE_PRESET_HOST
      )

      expect(first[:nonce]).not_to eq(second[:nonce])
    end

    context "when a preset is wired up incorrectly" do
      it "detects the widget inheriting the page's preset" do
        broken_service = Rack::MockRequest.new(
          RenderingAgreementSupport.build_app(widget_uses_page_preset: true)
        )

        expect {
          assert_declaration_agrees_with_header(
            broken_service.get("/widget"), RenderingAgreementSupport::WIDGET_PRESET_HOST
          )
        }.to raise_error(RenderingAgreementSupport::RenderingAgreementError, /preset host/)
      end

      it "detects a rendered nonce that is not present in the final header" do
        broken_service = Rack::MockRequest.new(
          RenderingAgreementSupport.build_app(nonces_cross_wired: true)
        )

        expect {
          assert_declaration_agrees_with_header(
            broken_service.get("/widget"), RenderingAgreementSupport::WIDGET_PRESET_HOST
          )
        }.to raise_error(
          RenderingAgreementSupport::RenderingAgreementError, /rendered nonce .* is absent/
        )
      end
    end
  end
end
