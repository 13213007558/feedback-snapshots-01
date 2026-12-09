#!/usr/bin/env ruby
# frozen_string_literal: true

# Entry point for the T17 post-commit notification cutover drill.
#
# Real two-PostgreSQL lab mode (env injected by .feedback/lab.py):
#   python3 .feedback/lab.py --peers 1 --seconds 240 -- \
#     ruby -I/work/lib notify_cutover/bin/drill.rb --profile full
#
# Local file-backed SQLite validation (no PostgreSQL required):
#   bash .feedback/ruby-env.sh notify_cutover/bin/drill.rb --local --quick

lib_dir = File.expand_path('../lib', __dir__)
$LOAD_PATH.unshift(lib_dir) unless $LOAD_PATH.include?(lib_dir)

require 'optparse'
require_relative '../lib/drill'

options = { local: false, profile: 'quick', run_root: nil, interval: 0.1 }
OptionParser.new do |parser|
  parser.banner = 'Usage: drill.rb [--local] [--quick|--full] [--run-root DIR] [--interval S]'
  parser.on('--local', 'Use file-backed SQLite shards instead of LAB_* PostgreSQL') do
    options[:local] = true
  end
  parser.on('--quick', 'Short profile (default)') { options[:profile] = 'quick' }
  parser.on('--full', 'Sustained pressure profile for the live two-PG lab') { options[:profile] = 'full' }
  parser.on('--profile NAME', 'Profile name (quick|full)') { |name| options[:profile] = name }
  parser.on('--run-root DIR', 'Directory for run artifacts (default: notify_cutover/run)') do |dir|
    options[:run_root] = File.expand_path(dir)
  end
  parser.on('--interval SECONDS', 'Outbox scanner poll interval', Float) { |value| options[:interval] = value }
  parser.on('-h', '--help', 'Show help') { puts parser; exit 0 }
end.parse!(ARGV)

lab_pg = !ENV['LAB_OLD_HOST'].to_s.empty? && !ENV['LAB_NEW_HOST'].to_s.empty?
mode = if options[:local] || ENV['NC_LOCAL'] == '1'
         :sqlite
       elsif lab_pg
         :pg
       else
         warn '[drill] LAB_OLD_HOST/LAB_NEW_HOST not set; falling back to local SQLite mode'
         :sqlite
       end

run_root = options[:run_root] || File.expand_path('../run', __dir__)
drill = NotifyCutover::Drill.new(
  mode: mode,
  profile: options[:profile],
  run_root: run_root,
  interval: options[:interval]
)
exit drill.run
