# frozen_string_literal: true
require File.dirname(__FILE__) + '/spec_helper'

RSpec.describe YARD::RestrictedIndex, :tmpdir do
  before do
    Registry.clear
    Registry.single_object_db = false
  end

  after do
    Registry.clear
    Registry.single_object_db = nil
  end

  def parse_source(source, filename = 'fixture.rb')
    File.write(filename, source)
    YARD.parse(filename)
  end

  def load_db(path)
    Registry.clear
    Registry.load!(path)
  end

  def create_docs
    parse_source <<-RUBY
      module Auth
        # @!macro [attach] authenticated
        #   Authenticates the request.
        #   @internal audit: shared secret lookup path
        #   @return [Boolean] authorized?
        def self.authenticated(*)
        end

        # Public login entry point.
        # @internal rate limit token bucket
        # @macro authenticated
        def login; end

        # Reconciles the ledger.
        # @internal settlement keys stay on the server
        # @param account [String] account id
        def reconcile(account); end

        private

        # Internal maintenance hook.
        # @internal do not publish
        def rotate_keys; end
      end
    RUBY
  end

  it "writes a restricted database whose objects remain locatable" do
    create_docs
    Registry.save(false, 'full.yardoc')
    Registry.save_restricted('public.yardoc', :deny_tags => [:internal])

    load_db('public.yardoc')
    expect(Registry.restricted?).to be true
    expect(Registry.at('Auth')).to be_a(CodeObjects::ModuleObject)
    expect(Registry.at('Auth#login')).to be_a(CodeObjects::MethodObject)
    expect(Registry.at('Auth#reconcile')).to be_a(CodeObjects::MethodObject)
    expect(Registry.at('Auth#rotate_keys')).to be_nil
    expect(Registry.at('.macro.authenticated')).to be_nil
  end

  it "removes unapproved comments and macro bodies from the public database" do
    create_docs
    Registry.save_restricted('public.yardoc', :deny_tags => [:internal])
    load_db('public.yardoc')

    login = Registry.at('Auth#login')
    expect(login.docstring.all).to eq 'Public login entry point.'
    expect(login.docstring.to_s).not_to include('token bucket')
    expect(login.docstring.tags.map(&:tag_name)).to include('return')
    expect(login.docstring.all).not_to include('@macro')

    reconcile = Registry.at('Auth#reconcile')
    expect(reconcile.docstring.all).not_to include('settlement keys')
    expect(reconcile.docstring.all).to include('@param')
  end

  it "keeps internal comments in the full database" do
    create_docs
    Registry.save(false, 'full.yardoc')
    load_db('full.yardoc')

    expect(Registry.restricted?).to be false
    expect(Registry.at('Auth#login').docstring.all).to include('rate limit token bucket')
    expect(Registry.at('Auth#reconcile').docstring.all).to include('settlement keys')
    expect(Registry.at('.macro.authenticated').macro_data).to include('shared secret')
    expect(Registry.at('Auth#rotate_keys')).to be_a(CodeObjects::MethodObject)
  end

  it "reapplies the captured policy when a restricted database is saved again" do
    create_docs
    Registry.save_restricted('public.yardoc', :deny_tags => [:internal])
    load_db('public.yardoc')

    parse_source <<-RUBY, 'extra.rb'
      module Auth
        # Audits access.
        # @internal audit trail token
        def audit; end
      end
    RUBY
    expect(Registry.at('Auth#audit').docstring.all).to include('audit trail token')

    Registry.save(true, 'public.yardoc')
    load_db('public.yardoc')
    expect(Registry.restricted?).to be true
    expect(Registry.restriction_policy.deny_tags).to eq [:internal]
    expect(Registry.at('Auth#login').docstring.all).to eq 'Public login entry point.'
    expect(Registry.at('Auth#audit').docstring.all).to eq 'Audits access.'
  end

  it "sanitizes merged definitions from several files" do
    File.write('first.rb', "module Ledger\n  # Posts a batch.\n  def post(x); end\nend\n")
    File.write('second.rb', "module Ledger\n  # Posts a batch. Internal batching notes.\n" \
                             "  # @internal settlement window\n  def post(x); end\nend\n")
    YARD.parse(%w(first.rb second.rb))
    expect(Registry.at('Ledger#post').docstring.all).to include('settlement window')

    Registry.save_restricted('public.yardoc', :deny_tags => [:internal])
    load_db('public.yardoc')
    expect(Registry.at('Ledger#post').docstring.all).to eq 'Posts a batch. Internal batching notes.'
    expect(Registry.at('Ledger#post').docstring.all).not_to include('settlement window')
  end

  it "does not expose inline source comments in the restricted database" do
    parse_source <<-RUBY
      class Worker
        # Runs the job.
        def run # secret: queue partition key
        end
      end
    RUBY
    Registry.save_restricted('public.yardoc', :deny_tags => [:internal])
    load_db('public.yardoc')
    expect(Registry.at('Worker#run').source).to eq "def run\nend"
    expect(Registry.at('Worker#run').source).not_to include('partition key')
  end

  it "does not modify the in-memory registry when writing a restricted database" do
    create_docs
    expect(Registry.at('Auth#login').docstring.all).to include('token bucket')
    Registry.save_restricted('public.yardoc', :deny_tags => [:internal])
    expect(Registry.at('Auth#login').docstring.all).to include('token bucket')
    expect(Registry.at('.macro.authenticated')).to be_a(CodeObjects::MacroObject)
  end

  it "supports the single-object database layout" do
    create_docs
    Registry.single_object_db = true
    Registry.save_restricted('public.yardoc', :deny_tags => [:internal])
    load_db('public.yardoc')
    expect(Registry.at('Auth#login')).to be_a(CodeObjects::MethodObject)
    expect(Registry.at('Auth#rotate_keys')).to be_nil
    expect(Registry.at('Auth#login').docstring.all).to eq 'Public login entry point.'
  end

  it "removes unapproved tags from stored raw text when a whitelist is set" do
    parse_source <<-RUBY
      class Restricted
        # Prose.
        # @param x [String] x
        # @return [String] y
        def run(x); end
      end
    RUBY
    Registry.save_restricted('public.yardoc', :approved_tags => [:return])
    load_db('public.yardoc')
    docstring = Registry.at('Restricted#run').docstring
    expect(docstring.all).to eq "Prose.\n@return [String] y"
    expect(docstring.tags.map(&:tag_name)).to eq ['return']
  end

  it "does not write unapproved text into any database file" do
    parse_source <<-RUBY
      module Auth
        # PUBLIC-PROSE-MARKER
        # @internal DISK-INTERNAL-MARKER
        # @param key [String] key
        def login(key); end

        private

        # DISK-PRIVATE-MARKER
        def rotate_keys; end
      end
    RUBY
    Registry.save_restricted('public.yardoc', :deny_tags => [:internal])

    database = Dir[File.join('public.yardoc', '**', '*')].
      select {|path| File.file?(path) }.map {|path| File.binread(path) }.join("\n")
    expect(database).not_to include('DISK-INTERNAL-MARKER')
    expect(database).not_to include('DISK-PRIVATE-MARKER')
    expect(database).not_to include('Auth#rotate_keys')
    expect(database).to include('PUBLIC-PROSE-MARKER')
  end

  it "only records checksums for files that define approved objects" do
    parse_source <<-RUBY, 'public_file.rb'
      # A public API.
      class Visible
        # Shows a record.
        def show; end
      end
    RUBY
    parse_source <<-RUBY, 'internal_file.rb'
      # Internal plumbing.
      # @private
      class Hidden
        # Internal detail.
        def hide; end
      end
    RUBY
    Registry.save_restricted('public.yardoc', :deny_tags => [:internal])
    checksums = File.read(File.join('public.yardoc', 'checksums'))
    expect(checksums).to include('public_file.rb')
    expect(checksums).not_to include('internal_file.rb')
  end

  it "stores the policy so another process can apply it" do
    create_docs
    Registry.save_restricted('public.yardoc', :deny_tags => [:internal, :audit])
    load_db('public.yardoc')
    expect(Registry.restriction_policy.deny_tags).to eq [:internal, :audit]
  end
end
