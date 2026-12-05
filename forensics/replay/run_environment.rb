# frozen_string_literal: true

require_relative 'common'

info = ForensicsCommon.runtime_info
ForensicsCommon.write_json(File.join(ForensicsCommon::RESULTS_DIR, 'environment.json'), info)

puts "ruby    #{info[:ruby][:version]} (#{info[:ruby][:executable]})"
puts "rack    #{info[:rack][:version]} -> #{info[:rack][:loaded_from]}"
puts "webrick #{info[:webrick][:version]} -> #{info[:webrick][:loaded_from]}"
puts "rackup  git=#{info[:rackup_under_test][:git_rev]}"
