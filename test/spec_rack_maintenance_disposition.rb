# frozen_string_literal: true

require 'rack'
require 'rack/mock'
require 'minitest/autorun'
require 'rack/contrib/backstage'
require 'rack/contrib/deflect'

# Operational acceptance for the maintenance boundary.
#
# The in-memory application always answers 503 so that the status alone can
# never tell on-call which layer produced the response.  Every layer can
# append a disposition entry, the application counts real invocations, and
# each application body counts both iteration and close.  The matrix swaps
# Rack::Backstage and Rack::Deflect, and adds a path-scoped maintenance
# exemption, so the evidence has to explain who stopped the request and who
# owns closing the response body.
module MaintenanceDispositionAcceptance
  def maintenance_page_path
    @maintenance_page_path ||= File.expand_path('Maintenance.html', __dir__)
  end

  def missing_page_path
    @missing_page_path ||= File.expand_path('Nonsense.html', __dir__)
  end
  DOWNSTREAM_BODY = 'downstream 503'

  class CountingBody
    attr_reader :each_calls, :close_calls, :chunks

    def initialize(payload)
      @payload = payload
      @each_calls = 0
      @close_calls = 0
      @chunks = []
    end

    def each
      @each_calls += 1
      @chunks << @payload
      yield @payload
    end

    def close
      @close_calls += 1
    end
  end

  class CountingApp
    attr_reader :calls, :bodies

    def initialize(status = 503)
      @status = status
      @calls = 0
      @bodies = []
    end

    def call(_env)
      @calls += 1
      body = CountingBody.new(DOWNSTREAM_BODY)
      @bodies << body
      [@status, {'content-type' => 'text/plain', 'content-length' => DOWNSTREAM_BODY.bytesize.to_s}, body]
    end

    def last_body
      @bodies.last
    end
  end

  # Stands in for the Rack server: consumes the returned body once and closes
  # it once.  It records whether the close was delegated to the body that the
  # middleware returned, which is how the test tells the owner of the body
  # apart from a bystander layer.
  class ServerProbe
    attr_reader :each_calls, :close_calls, :delegated_close

    def initialize(body)
      @body = body
      @each_calls = 0
      @close_calls = 0
      @delegated_close = false
      @closed = false
    end

    def each(&block)
      @each_calls += 1
      @body.each(&block) if @body.respond_to?(:each)
    end

    def close
      return if @closed
      @closed = true
      @close_calls += 1
      if @body.respond_to?(:close)
        @delegated_close = true
        @body.close
      end
    end
  end

  Result = Struct.new(
    :name, :status, :app_calls, :entries, :served_downstream_body,
    :downstream_body, :server_probe, :chunks, :headers,
    keyword_init: true
  )

  module_function

  def build(order:, maintenance_page:, exempt_paths: [], blacklist: [], whitelist: [], path: '/', remote_addr: '203.0.113.7')
    app = CountingApp.new
    entries = []

    backstage = lambda do |inner|
      Rack::Backstage.new(
        inner,
        maintenance_page,
        :exempt_paths => exempt_paths,
        :disposition => entries
      )
    end

    deflect = lambda do |inner|
      Rack::Deflect.new(
        inner,
        :blacklist => blacklist,
        :whitelist => whitelist,
        :disposition => entries
      )
    end

    stack = case order
            when :backstage_outer then backstage.call(deflect.call(app))
            when :deflect_outer then deflect.call(backstage.call(app))
            else raise ArgumentError, "unknown order #{order.inspect}"
            end

    env = Rack::MockRequest.env_for(path, 'REMOTE_ADDR' => remote_addr)
    status, headers, body = stack.call(env)

    # Snapshot the decision trail before the server consumes the body: these
    # are the request records on-call reads to explain the response.
    served_downstream_body = !app.last_body.nil? && body.equal?(app.last_body)
    probe = ServerProbe.new(body)
    chunks = []
    probe.each { |chunk| chunks << chunk }
    probe.close

    Result.new(
      :name => nil,
      :status => status.to_i,
      :headers => headers,
      :app_calls => app.calls,
      :entries => entries.dup,
      :served_downstream_body => served_downstream_body,
      :downstream_body => app.last_body,
      :server_probe => probe,
      :chunks => chunks
    )
  end

  def downstream_each(result)
    result.downstream_body ? result.downstream_body.each_calls : 0
  end

  def downstream_close(result)
    result.downstream_body ? result.downstream_body.close_calls : 0
  end

  def decisions(result)
    result.entries.map { |entry| [entry[:layer], entry[:decision]] }
  end

  def short_circuit_layers(result)
    result.entries.select { |entry| entry[:decision] == :short_circuit }.map { |entry| entry[:layer] }
  end

  def record(name)
    result = yield
    result.name = name
    EVIDENCE << result
    result
  end

  EVIDENCE = []

  def print_evidence
    return if EVIDENCE.empty?

    puts
    puts 'maintenance disposition evidence'
    header = format('%-44s %6s %5s %-12s %-16s %10s %10s %6s',
                    'case', 'status', 'app', 'short-circuit', 'decisions',
                    'down-each', 'down-close', 'served')
    puts header
    puts '-' * header.length
    EVIDENCE.each do |result|
      decisions = result.entries.map { |e| "#{e[:layer]}/#{e[:decision]}" }.join(',')
      puts format('%-44s %6d %5d %-12s %-16s %10d %10d %6s',
                  result.name,
                  result.status,
                  result.app_calls,
                  short_circuit_layers(result).join(',') || '-',
                  decisions.empty? ? '-' : decisions,
                  downstream_each(result),
                  downstream_close(result),
                  result.served_downstream_body ? 'yes' : 'no')
    end
    puts
    puts 'request records'
    EVIDENCE.each do |result|
      result.entries.each do |entry|
        puts format('  %-44s %-10s %-18s %-20s downstream=%s',
                    result.name,
                    entry[:layer],
                    entry[:decision],
                    entry[:reason],
                    entry[:downstream])
      end
    end
    puts "down-each/down-close are the real application body's each/close counts."
  end
end

Minitest.after_run { MaintenanceDispositionAcceptance.print_evidence }

describe 'maintenance disposition acceptance' do
  include MaintenanceDispositionAcceptance

  def assert_reconciled(result, status:, app_calls:, short_circuit:, decisions:)
    _(result.status).must_equal(status)
    _(result.app_calls).must_equal(app_calls)

    _(short_circuit_layers(result)).must_equal(Array(short_circuit))
    _(decisions(result).sort_by(&:to_s)).must_equal(decisions.sort_by(&:to_s))

    # A layer that claims a pass must have invoked the layer below it; a
    # short-circuit must never claim to have entered anything downstream.
    result.entries.each do |entry|
      if entry[:decision] == :short_circuit
        _(entry[:downstream]).must_equal(:skipped)
      else
        _(entry[:downstream]).must_equal(:called)
      end
    end

    # The server consumes and closes exactly the body it was handed.
    _(result.server_probe.each_calls).must_equal(1)
    _(result.server_probe.close_calls).must_equal(1)

    if app_calls.zero?
      # No application body was ever produced, so there is no downstream
      # close to pay for; the short-circuit layer's own body is the one the
      # server closed.
      _(result.served_downstream_body).must_equal(false)
      _(result.server_probe.delegated_close).must_equal(false)
      _(downstream_each(result)).must_equal(0)
      _(downstream_close(result)).must_equal(0)
    else
      # The application body reached the client and is closed exactly once,
      # by the server, through the pass-through layers.
      _(result.served_downstream_body).must_equal(true)
      _(result.server_probe.delegated_close).must_equal(true)
      _(downstream_each(result)).must_equal(1)
      _(downstream_close(result)).must_equal(1)
    end
  end

  specify 'Backstage outer: maintenance page wins before Deflect or the app' do
    result = record("Backstage outer: maintenance page wins before Deflect or the app") do
      build(:order => :backstage_outer, :maintenance_page => maintenance_page_path)
    end

    assert_reconciled(
      result,
      :status => 503,
      :app_calls => 0,
      :short_circuit => :backstage,
      :decisions => [[:backstage, :short_circuit]]
    )

    _(result.chunks.join).must_equal('Under maintenance.')
    _(result.entries.length).must_equal(1)
    _(result.headers['content-type']).must_equal('text/html')
  end

  specify 'Backstage outer: exempt path reaches Deflect, which then short-circuits' do
    result = record("Backstage outer: exempt path reaches Deflect, which then short-circuits") do
      build(
        :order => :backstage_outer,
        :maintenance_page => maintenance_page_path,
        :exempt_paths => ['/health'],
        :blacklist => ['203.0.113.7'],
        :path => '/health'
      )
    end

    assert_reconciled(
      result,
      :status => 403,
      :app_calls => 0,
      :short_circuit => :deflect,
      :decisions => [[:backstage, :pass], [:deflect, :short_circuit]]
    )

    backstage = result.entries.find { |entry| entry[:layer] == :backstage }
    _(backstage[:reason]).must_equal(:maintenance_exempt)
    deflect = result.entries.find { |entry| entry[:layer] == :deflect }
    _(deflect[:reason]).must_equal(:blacklist)
  end

  specify 'Backstage outer: exempt path is the same 503 from the real app' do
    result = record("Backstage outer: exempt path is the same 503 from the real app") do
      build(
        :order => :backstage_outer,
        :maintenance_page => maintenance_page_path,
        :exempt_paths => ['/health'],
        :path => '/health'
      )
    end

    assert_reconciled(
      result,
      :status => 503,
      :app_calls => 1,
      :short_circuit => [],
      :decisions => [[:backstage, :pass], [:deflect, :pass]]
    )

    _(result.chunks.join).must_equal(MaintenanceDispositionAcceptance::DOWNSTREAM_BODY)
    _(result.downstream_body.each_calls).must_equal(1)
    _(result.downstream_body.close_calls).must_equal(1)
  end

  specify 'Backstage outer: a resource-pattern exemption reaches the app' do
    result = record("Backstage outer: a resource-pattern exemption reaches the app") do
      build(
        :order => :backstage_outer,
        :maintenance_page => maintenance_page_path,
        :exempt_paths => [%r{\A/assets/}],
        :path => '/assets/app.js'
      )
    end

    assert_reconciled(
      result,
      :status => 503,
      :app_calls => 1,
      :short_circuit => [],
      :decisions => [[:backstage, :pass], [:deflect, :pass]]
    )

    _(result.chunks.join).must_equal(MaintenanceDispositionAcceptance::DOWNSTREAM_BODY)
  end

  specify 'Deflect outer: Deflect stops before Backstage can show the page' do
    result = record("Deflect outer: Deflect stops before Backstage can show the page") do
      build(
        :order => :deflect_outer,
        :maintenance_page => maintenance_page_path,
        :blacklist => ['203.0.113.7']
      )
    end

    assert_reconciled(
      result,
      :status => 403,
      :app_calls => 0,
      :short_circuit => :deflect,
      :decisions => [[:deflect, :short_circuit]]
    )

    _(result.chunks).must_equal([])
    _(result.entries.length).must_equal(1)
  end

  specify 'Deflect outer: Deflect passes, Backstage short-circuits, app never ran' do
    result = record("Deflect outer: Deflect passes, Backstage short-circuits, app never ran") do
      build(:order => :deflect_outer, :maintenance_page => maintenance_page_path)
    end

    assert_reconciled(
      result,
      :status => 503,
      :app_calls => 0,
      :short_circuit => :backstage,
      :decisions => [[:deflect, :pass], [:backstage, :short_circuit]]
    )

    _(result.chunks.join).must_equal('Under maintenance.')
    _(result.entries.length).must_equal(2)
  end

  specify 'Deflect outer: exempt path is the same 503 from the real app' do
    result = record("Deflect outer: exempt path is the same 503 from the real app") do
      build(
        :order => :deflect_outer,
        :maintenance_page => maintenance_page_path,
        :exempt_paths => ['/health'],
        :path => '/health'
      )
    end

    assert_reconciled(
      result,
      :status => 503,
      :app_calls => 1,
      :short_circuit => [],
      :decisions => [[:deflect, :pass], [:backstage, :pass]]
    )

    _(result.chunks.join).must_equal(MaintenanceDispositionAcceptance::DOWNSTREAM_BODY)
  end

  specify 'Deflect outer: order means the exemption is never consulted for a blocked address' do
    result = record("Deflect outer: order means the exemption is never consulted for a blocked address") do
      build(
        :order => :deflect_outer,
        :maintenance_page => maintenance_page_path,
        :exempt_paths => ['/health'],
        :blacklist => ['203.0.113.7'],
        :path => '/health'
      )
    end

    assert_reconciled(
      result,
      :status => 403,
      :app_calls => 0,
      :short_circuit => :deflect,
      :decisions => [[:deflect, :short_circuit]]
    )

    _(result.entries.map { |entry| entry[:layer] }).wont_include(:backstage)
  end

  specify 'no maintenance page: the identical 503 comes from the real app' do
    result = record("no maintenance page: the identical 503 comes from the real app") do
      build(:order => :backstage_outer, :maintenance_page => missing_page_path)
    end

    assert_reconciled(
      result,
      :status => 503,
      :app_calls => 1,
      :short_circuit => [],
      :decisions => [[:backstage, :pass], [:deflect, :pass]]
    )

    _(result.chunks.join).must_equal(MaintenanceDispositionAcceptance::DOWNSTREAM_BODY)
    _(result.entries.map { |entry| entry[:reason] }).must_include(:no_maintenance_page)
  end
end
