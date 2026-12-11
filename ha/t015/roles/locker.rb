# frozen_string_literal: true

# Standalone Que locker role for the T015 drill.
#
#   ruby roles/locker.rb --name NAME --lib /work/lib --dsn URL \
#     [--workers 10,20,30] [--poll-interval 0.05] [--listen/--no-listen] \
#     [--claim-versions 1,2] [--takeover-versions 1]
#
# The --lib directory is prepended to $LOAD_PATH before `require 'que'`, so
# the same role drives either the fixed generation (/work/lib, flag 2 with the
# new policy) or the legacy generation (ha/t015/legacy_lib, flag 1 strict).

require 'optparse'
require 'fileutils'
require 'logger'

options = {
  name: 'locker',
  lib: '/work/lib',
  workers: '10,20,30',
  poll_interval: 0.05,
  listen: true,
  claim_versions: nil,
  takeover_versions: [],
}

parser = OptionParser.new do |opts|
  opts.on('--name NAME') { |v| options[:name] = v }
  opts.on('--lib PATH') { |v| options[:lib] = v }
  opts.on('--dsn URL') { |v| options[:dsn] = v }
  opts.on('--workers LIST') { |v| options[:workers] = v.split(',').map { |x| x.strip.then { |s| s == 'nil' ? nil : s.to_i } } }
  opts.on('--poll-interval FLOAT', Float) { |v| options[:poll_interval] = v }
  opts.on('--claim-versions LIST') { |v| options[:claim_versions] = v.split(',').map(&:to_i) }
  opts.on('--takeover-versions LIST') { |v| options[:takeover_versions] = v.split(',').map(&:to_i) }
  opts.on('--[no-]listen') { |v| options[:listen] = v }
end
parser.parse!(ARGV)

raise '--dsn is required' unless options[:dsn]

$LOAD_PATH.unshift(File.expand_path(options[:lib]))
require 'que'
require_relative '../jobs'

name = options[:name]
$stdout.sync = true
$stderr.sync = true

Que.logger = Logger.new($stdout)
Que.logger.level = Logger::WARN
Que.error_notifier = ->(error, *) { warn "[#{name}] que error: #{error.class}: #{error.message}" }

require_relative '../common'
T015::Common.configure_que_pool(options[:dsn])

puts "[#{name}] starting lib=#{options[:lib]} native_schema=#{Que.job_schema_version} " \
     "claim=#{options[:claim_versions] || 'default'} takeover=#{options[:takeover_versions].inspect} " \
     "workers=#{options[:workers].inspect} listen=#{options[:listen]}"

locker_options = {
  queues: ['default'],
  connection_url: options[:dsn],
  listen: options[:listen],
  poll: true,
  poll_interval: options[:poll_interval],
  wait_period: 20,
  maximum_buffer_size: 16,
  worker_priorities: options[:workers],
}

# The legacy generation uses the pristine Que::Locker signature (strict
# same-version claim); only the patched /work/lib build understands the
# explicit version-policy keywords.
locker_parameters = Que::Locker.instance_method(:initialize).parameters
supports_version_policy = locker_parameters.any? { |_kind, parameter_name| parameter_name == :claim_versions }
if supports_version_policy
  locker_options[:claim_versions] = options[:claim_versions]
  locker_options[:takeover_versions] = options[:takeover_versions]
end

locker = Que::Locker.new(**locker_options)

stop_requested = false
Signal.trap('TERM') { stop_requested = true }
Signal.trap('INT')  { stop_requested = true }

while !stop_requested
  sleep 0.1
end

puts "[#{name}] stopping gracefully"
locker.stop!
puts "[#{name}] stopped"
exit 0
