# frozen_string_literal: true
require File.dirname(__FILE__) + '/spec_helper'
require 'yard/cli/yardoc'

RSpec.describe YARD::CLI::Yardoc, :tmpdir do
  before do
    @yardoc = described_class.new
    @yardoc.statistics = false
    @yardoc.use_yardopts_file = false
    @yardoc.use_document_file = false
    Registry.clear
    Registry.single_object_db = false
  end

  after do
    Registry.clear
    Registry.single_object_db = nil
  end

  it "accepts --restricted-index and --restricted-tag" do
    @yardoc.parse_arguments('--restricted-index', 'public.yardoc',
                            '--restricted-tag', 'internal', 'lib/**/*.rb')
    expect(@yardoc.restricted_db).to eq 'public.yardoc'
    expect(@yardoc.restricted_policy.deny_tags).to include(:internal)
    expect(@yardoc.save_yardoc).to be true
  end

  it "writes a restricted index from the parsed source" do
    File.write('service.rb', <<-RUBY)
      module Service
        # Purges stale jobs.
        # @internal maintenance token
        # @param age [Integer] age
        def purge(age); end

        private

        # Internal reset.
        def reset!; end
      end
    RUBY

    @yardoc.run('-n', '--restricted-index', 'public.yardoc', 'service.rb')
    expect(File.directory?('public.yardoc')).to be true
    expect(File.directory?(Registry.yardoc_file)).to be true

    Registry.clear
    Registry.load!('public.yardoc')
    expect(Registry.restricted?).to be true
    expect(Registry.at('Service#purge')).to be_a(CodeObjects::MethodObject)
    expect(Registry.at('Service#reset!')).to be_nil
    expect(Registry.at('Service#purge').docstring.all).to eq "Purges stale jobs.\n" \
      '@param age [Integer] age'
  end
end
