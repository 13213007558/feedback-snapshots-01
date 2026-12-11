# frozen_string_literal: true

$LOAD_PATH.unshift(File.expand_path('../lib', __dir__))
$LOAD_PATH.unshift(File.expand_path('.', __dir__))

require_relative 'test_helper'

Dir[File.join(__dir__, '*_test.rb')].sort.each do |f|
  warn "loading #{File.basename(f)}"
  require f
end
