# frozen_string_literal: true

require 'uri'
require 'rack/test'
require_relative 'partner_recovery_app'

# Print the two evidence streams for the full chain as plain text so an
# integrator can eyeball exactly what was promised and what was received.
class FlowInspector
  include Rack::Test::Methods

  FORM = {
    'case_ref' => 'PR-7781',
    'partner_id' => 'P-51023',
    'contact_name' => '林小满',
    'contact_email' => 'xiaoman.lin@example.test',
    'reason' => '合作方账号恢复'
  }.freeze

  def initialize
    @app = PartnerRecoveryApp.new
  end

  attr_reader :app

  def resolve(location_header)
    (URI.parse(last_request.url) + URI.parse(location_header)).to_s
  end

  def client_next_body
    input = last_request.body
    return '' unless input.respond_to?(:rewind)
    input.rewind
    body = input.read
    input.rewind
    body
  end

  def run
    post '/partners/recovery', FORM
    record(1)
    follow_redirect!
    record(2)
    follow_redirect!
    print_application_observations
    print_client_transitions
    print_terminal
  end

  private

  def record(hop)
    @transitions ||= []
    @transitions << {
      hop: hop,
      status: last_response.status,
      location_header: last_response.headers['location'],
      resolved_target: resolve(last_response.headers['location']),
      next_method: last_response.status == 307 ? last_request.request_method : 'GET',
      next_body: last_response.status == 307 ? client_next_body : ''
    }
  end

  def print_application_observations
    puts '== 应用本身的观察 (PartnerRecoveryApp#observations) =='
    app.observations.each do |entry|
      puts "[#{entry.seq}] #{entry.method} #{entry.path}" \
           "#{entry.query.empty? ? '' : "?#{entry.query}"}"
      puts "    content-type   : #{entry.content_type.inspect}"
      puts "    content-length : #{entry.content_length.inspect}"
      puts "    实际读取的正文 : #{entry.raw_body.inspect}"
      puts "    解析后的参数   : #{entry.params.inspect}"
      puts "    referer        : #{entry.referer.inspect}"
    end
    puts
  end

  def print_client_transitions
    puts '== 测试客户端为构造下一次请求提供的行为 (follow_redirect!) =='
    @transitions.each do |transition|
      puts "[hop #{transition[:hop]}] 状态 #{transition[:status]}"
      puts "    相对 Location  : #{transition[:location_header].inspect}"
      puts "    解析后的目标   : #{transition[:resolved_target].inspect}"
      puts "    下一跳方法     : #{transition[:next_method]}"
      puts "    下一跳正文     : #{transition[:next_body].inspect}"
    end
    puts
  end

  def print_terminal
    puts "== 终局页面 (GET #{last_request.path_info}) =="
    puts "status: #{last_response.status}"
    puts "body  : #{last_response.body}"
  end
end

FlowInspector.new.run
