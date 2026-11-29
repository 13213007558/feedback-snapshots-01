# frozen_string_literal: true

require 'fileutils'
require 'json'
require 'rack/mock'

require_relative 'app'

module PartnerPortal
  # Minimal browser stand-in. It implements the part of the Fetch/CORS model
  # that matters here:
  #
  #   * A preflight response with Access-Control-Max-Age is cached per
  #     (origin, path, method, headers).
  #   * While the cache entry is fresh, no new preflight is sent; the browser
  #     reuses the old approval and issues the actual request directly.
  #   * The browser blocks a response from reaching page script when it lacks
  #     a matching Access-Control-Allow-Origin (reported as "cors-blocked").
  #
  # The "network" is Rack::MockRequest, so nothing binds a TCP port.
  class BrowserSession
    CacheEntry = Struct.new(:status, :headers, :saved_at, :max_age, keyword_init: true)

    def initialize(app, label)
      @client = Rack::MockRequest.new(app)
      @label = label
      @preflight_cache = {}
      @traffic = []
    end

    attr_reader :traffic, :preflight_cache

    # CORS-enabled write. Returns a hash describing the outcome.
    def cors_write(origin, path, now:)
      cache_key = [origin, path, 'POST', 'content-type']

      if (cached = @preflight_cache[cache_key]) && fresh?(cached, now)
        preflight = { reused: true, cached_at: cached.saved_at, max_age: cached.max_age }
      else
        pf = request_preflight(origin, path)
        preflight = { reused: false, status: pf.status, headers: cors_headers(pf.headers) }
        max_age = pf.headers['access-control-max-age']&.to_i
        if pf.status == 200 && pf.headers['access-control-allow-origin'] && max_age && max_age.positive?
          @preflight_cache[cache_key] =
            CacheEntry.new(status: pf.status, headers: pf.headers, saved_at: now, max_age: max_age)
        end
      end

      actual = @client.post(path, 'HTTP_ORIGIN' => origin, 'CONTENT_TYPE' => 'application/json')
      visible = cors_visible?(actual, origin) ? 'delivered-to-page' : 'cors-blocked'
      record(origin, path, actual.status, visible, actual.headers)
      {
        preflight: preflight,
        actual_status: actual.status,
        response_class: visible,
        allow_origin: actual.headers['access-control-allow-origin'],
        x_rack_cors: actual.headers['x-rack-cors'],
        body: actual.body
      }
    end

    # Public read via CORS; preflight only needed because we send a header.
    def cors_public_read(origin, path, now:)
      cache_key = [origin, path, 'GET', 'x-trace']
      if (cached = @preflight_cache[cache_key]) && fresh?(cached, now)
        preflight = { reused: true }
      else
        pf = request_preflight(origin, path, method: 'GET', headers: 'x-trace')
        preflight = { reused: false, status: pf.status, headers: cors_headers(pf.headers) }
        max_age = pf.headers['access-control-max-age']&.to_i
        if pf.status == 200 && pf.headers['access-control-allow-origin']
          @preflight_cache[cache_key] =
            CacheEntry.new(status: pf.status, headers: pf.headers, saved_at: now,
                           max_age: max_age || 0)
        end
      end

      actual = @client.get(path, 'HTTP_ORIGIN' => origin, 'HTTP_X_TRACE' => '1')
      visible = cors_visible?(actual, origin) ? 'delivered-to-page' : 'cors-blocked'
      record(origin, path, actual.status, visible, actual.headers)
      { preflight: preflight, actual_status: actual.status, response_class: visible,
        allow_origin: actual.headers['access-control-allow-origin'] }
    end

    # Force a brand-new preflight (e.g. cache cleared) to show what the server
    # answers *now*, after revocation.
    def fresh_preflight(origin, path)
      pf = request_preflight(origin, path)
      {
        status: pf.status,
        allow_origin: pf.headers['access-control-allow-origin'],
        allow_methods: pf.headers['access-control-allow-methods'],
        max_age: pf.headers['access-control-max-age'],
        x_rack_cors: pf.headers['x-rack-cors']
      }
    end

    private

    def request_preflight(origin, path, method: 'POST', headers: 'content-type')
      @client.request(
        'OPTIONS', path,
        'HTTP_ORIGIN' => origin,
        'HTTP_ACCESS_CONTROL_REQUEST_METHOD' => method,
        'HTTP_ACCESS_CONTROL_REQUEST_HEADERS' => headers
      )
    end

    def fresh?(entry, now)
      now - entry.saved_at < entry.max_age
    end

    def cors_visible?(response, origin)
      allowed = response.headers['access-control-allow-origin']
      allowed == '*' || allowed == origin
    end

    def cors_headers(headers)
      headers.each_with_object({}) do |(k, v), acc|
        acc[k] = v if k.start_with?('access-control-') || k == 'x-rack-cors'
      end
    end

    def record(origin, path, status, klass, headers)
      @traffic << { origin: origin, path: path, status: status, class: klass,
                    x_rack_cors: headers['x-rack-cors'] }
    end
  end

  class Demo
    OUT_DIR = File.expand_path('output', __dir__)
    PREFLIGHT_FILE = File.join(OUT_DIR, 'approved_preflight.json')
    REPORT_FILE = File.join(OUT_DIR, 'report.json')

    def run
      FileUtils.mkdir_p(OUT_DIR)
      registry = CorsGrantRegistry.new
      counter = App::WriteCounter.new
      # Long-lived preflight cache: 24h, mimicking a long Max-Age grant.
      registry.grant(App::PARTNER_ORIGIN, App::WRITE_ACTION, max_age: 86_400)
      registry.grant(App::SIBLING_ORIGIN, App::WRITE_ACTION, max_age: 86_400)

      app = App.build(registry, counter)
      browser = BrowserSession.new(app, 'partner-browser')

      report = { phases: [] }

      # Phase 1: while the grant is registered, perform the write. A preflight
      # is approved and cached by the browser.
      first = browser.cors_write(App::PARTNER_ORIGIN, App::SENSITIVE_PATH, now: 0)
      report[:phases] << { name: '1_approved_write', result: first }

      # Persist the approved preflight response locally, exactly as the browser
      # would hold it in its preflight cache.
      cache_entry = browser.preflight_cache[[App::PARTNER_ORIGIN, App::SENSITIVE_PATH, 'POST', 'content-type']]
      saved = {
        cache_key: { origin: App::PARTNER_ORIGIN, path: App::SENSITIVE_PATH,
                     method: 'POST', headers: 'content-type' },
        saved_at: 0,
        status: cache_entry.status,
        headers: cache_entry.headers.each_with_object({}) do |(k, v), h|
          h[k] = v if k.start_with?('access-control-')
        end
      }
      File.write(PREFLIGHT_FILE, JSON.pretty_generate(saved))
      report[:saved_preflight_file] = PREFLIGHT_FILE

      # Also exercise the public interface; its preflight stays independent.
      public_ok = browser.cors_public_read('https://any-site.example', "#{App::PUBLIC_PATH}/all", now: 0)
      report[:phases] << { name: '2_public_read_baseline', result: public_ok }

      # Phase 3: operations revokes the single write permission. The browser's
      # cached preflight is untouched (we deliberately do not clear it).
      registry.revoke(App::PARTNER_ORIGIN, App::WRITE_ACTION)
      report[:registry_after_revoke] = registry.entries.map(&:to_h)

      # What does a *fresh* preflight answer now? It must carry no CORS headers.
      fresh = browser.fresh_preflight(App::PARTNER_ORIGIN, App::SENSITIVE_PATH)
      report[:phases] << { name: '3_fresh_preflight_after_revoke', result: fresh }

      # Phase 4: reuse the saved browser state. The cached preflight is still
      # fresh (24h), so the browser skips preflight and sends the real request.
      reused = browser.cors_write(App::PARTNER_ORIGIN, App::SENSITIVE_PATH, now: 3600)
      report[:phases] << { name: '4_write_using_cached_preflight', result: reused }

      # Phase 5: the still-registered sibling origin keeps full access.
      sibling = browser.cors_write(App::SIBLING_ORIGIN, App::SENSITIVE_PATH, now: 3600)
      report[:phases] << { name: '5_sibling_origin_still_allowed', result: sibling }

      # Phase 6: public interface preflight remains normal after revocation.
      public_after = browser.cors_public_read('https://any-site.example',
                                              "#{App::PUBLIC_PATH}/all", now: 3600)
      report[:phases] << { name: '6_public_read_after_revoke', result: public_after }

      report[:business_write_count] = counter.value
      report[:traffic_log] = browser.traffic

      File.write(REPORT_FILE, JSON.pretty_generate(report))

      verify!(report)
      print_summary(report)
      report
    end

    private

    def verify!(report)
      by_name = report[:phases].each_with_object({}) { |p, h| h[p[:name]] = p[:result] }
      errors = []

      # Only two writes may land: the approved one, and the sibling's. The
      # revoked partner's cached-preflight write must not increment the counter.
      unless report[:business_write_count] == 2
        errors << "expected write count 2, got #{report[:business_write_count]}"
      end

      unless by_name['1_approved_write'][:actual_status] == 201 &&
             by_name['1_approved_write'][:response_class] == 'delivered-to-page'
        errors << 'phase 1 approved write did not succeed'
      end

      fresh = by_name['3_fresh_preflight_after_revoke']
      unless fresh[:status] == 200 && fresh[:allow_origin].nil? &&
             fresh[:allow_methods].nil? && fresh[:max_age].nil?
        errors << "fresh preflight after revoke should carry no CORS headers: #{fresh.inspect}"
      end

      cached = by_name['4_write_using_cached_preflight']
      unless cached[:preflight][:reused] == true
        errors << 'phase 4 did not reuse the cached preflight'
      end
      unless cached[:actual_status] == 403
        errors << "revoked write expected 403 from entry guard, got #{cached[:actual_status]}"
      end
      unless cached[:response_class] == 'cors-blocked'
        errors << 'revoked write response should be invisible to page script (no CORS headers)'
      end

      sibling = by_name['5_sibling_origin_still_allowed']
      unless sibling[:actual_status] == 201 &&
             sibling[:response_class] == 'delivered-to-page' &&
             sibling[:allow_origin] == App::SIBLING_ORIGIN
        errors << "sibling origin was not preserved: #{sibling.inspect}"
      end

      pub = by_name['6_public_read_after_revoke']
      unless pub[:actual_status] == 200 && pub[:allow_origin] == '*'
        errors << 'public read surface changed after write revocation'
      end

      raise "demo verification failed:\n  - #{errors.join("\n  - ")}" unless errors.empty?

      @verified = true
    end

    def print_summary(report)
      puts '=' * 72
      puts 'Partner portal: revoke one write permission despite a cached preflight'
      puts '=' * 72
      puts "Saved approved preflight -> #{PREFLIGHT_FILE}"
      puts "Full report               -> #{REPORT_FILE}"
      puts
      report[:phases].each do |phase|
        r = phase[:result]
        line = "[#{phase[:name]}]"
        detail =
          case phase[:name]
          when '1_approved_write', '4_write_using_cached_preflight', '5_sibling_origin_still_allowed'
            "preflight=#{r[:preflight].inspect} actual=#{r[:actual_status]} class=#{r[:response_class]} cors=#{r[:x_rack_cors].inspect}"
          when '2_public_read_baseline', '6_public_read_after_revoke'
            "actual=#{r[:actual_status]} class=#{r[:response_class]} allow-origin=#{r[:allow_origin].inspect}"
          when '3_fresh_preflight_after_revoke'
            "status=#{r[:status]} allow-origin=#{r[:allow_origin].inspect} cors=#{r[:x_rack_cors].inspect}"
          end
        puts "  #{line}\n    #{detail}"
      end
      puts
      puts "Business write count : #{report[:business_write_count]} (approved + sibling; revoked write rejected)"
      puts "Registry after revoke: #{report[:registry_after_revoke].inspect}"
      puts "Verification         : #{@verified ? 'PASSED' : 'FAILED'}"
    end
  end
end

PartnerPortal::Demo.new.run if $PROGRAM_NAME == __FILE__
