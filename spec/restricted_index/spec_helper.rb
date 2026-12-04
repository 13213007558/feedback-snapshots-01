# frozen_string_literal: true
require File.expand_path(File.join(File.dirname(__FILE__), '..', 'spec_helper'))
require 'tmpdir'
require 'fileutils'

RSpec.configure do |config|
  config.around(:each, :tmpdir) do |example|
    Dir.mktmpdir do |dir|
      Dir.chdir(dir) { example.run }
    end
  end
end
