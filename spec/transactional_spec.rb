require_relative 'spec_helper'
require 'fileutils'
require 'tmpdir'
require 'timeout'

describe Rack::Unreloader do
  describe "with transactional reloading" do
    before do
      @dir = Dir.mktmpdir('unreloader-transactional')
      @entry_file = File.join(@dir, 'app.rb')
      @admin_file = File.join(@dir, 'admin.rb')
      @helper_file = File.join(@dir, 'helper.rb')
    end

    after do
      FileUtils.rm_rf(@dir) if @dir
    end

    # Write a file and make sure the reloader observes a newer mtime than the
    # previous version.
    def write_file(file, content)
      sleep 0.01
      File.write(file, content)
      sleep 0.01
    end

    def write_app(version, options={})
      write_file(@helper_file, "module Helper; VERSION = #{version.inspect}; end\n")
      write_file(@entry_file, <<~APP)
        require_relative 'helper'
        class App
          def self.call(env)
            if gate = env[:gate]
              gate[0] << :entered
              gate[1].pop
            end
            [env[:id], Helper::VERSION]
          end
        end
      APP
    end

    def build_unreloader(opts={})
      entry = opts.fetch(:entry, 'App')
      ru = Rack::Unreloader.new({:transactional => true, :cooldown => nil, :logger => logger, :entry => entry}.merge(opts))
      @ru = ru
      Object.const_set(:RU, ru)
      ru
    end

    it "loads all entry files before serving the first transactional version" do
      write_app('v1')
      write_file(@admin_file, "class AdminApp; def self.call(env); :admin; end; end\n")
      ru = build_unreloader(:entries => ['App', 'AdminApp'])
      ru.require @entry_file
      ru.require @admin_file
      ru.version.must_be_nil
      ru.start!
      ru.version.must_equal 1
      ru.call({:id => 1}).must_equal [1, 'v1']
      ru.endpoint('AdminApp').call({}).must_equal :admin
      ru.unloads.must_equal []
    end

    it "does not start a partial version before all named entries are registered" do
      write_app('v1')
      ru = build_unreloader(:entries => ['App', 'AdminApp'])
      ru.require @entry_file
      ru.version.must_be_nil
      ru.transactional_reloader.current.must_be_nil

      write_file(@admin_file, "class AdminApp; def self.call(env); :admin; end; end\n")
      ru.require @admin_file
      ru.version.must_be_nil
      ru.call({:id => 1}).must_equal [1, 'v1']
      ru.version.must_equal 1
      ru.endpoint('AdminApp').call({}).must_equal :admin
    end

    it "prepares a complete candidate and adopts it only when requested" do
      write_app('v1')
      ru = build_unreloader
      ru.require @entry_file
      ru.call({:id => 1}).must_equal [1, 'v1']

      write_app('v2')
      candidate = ru.prepare_candidate
      candidate.version.must_equal 2
      ru.version.must_equal 1
      ru.call({:id => 2}).must_equal [2, 'v1']

      ru.adopt_candidate(candidate)
      ru.version.must_equal 2
      ru.call({:id => 3}).must_equal [3, 'v2']
    end

    it "unloads a candidate that fails while loading another file, keeping the active version" do
      write_app('v1')
      ru = build_unreloader
      ru.require @entry_file
      ru.call({:id => 1}).must_equal [1, 'v1']

      write_file(@helper_file, "module Helper; VERSION = 'broken'; end\nraise 'helper exploded'\n")
      proc{ru.prepare_candidate}.must_raise RuntimeError
      ru.version.must_equal 1
      ru.call({:id => 2}).must_equal [2, 'v1']

      record = ru.unloads.last
      record.version.must_equal 2
      record.reason.must_equal :failed
      record.files.sort.must_equal [@entry_file, @helper_file].sort
      ru.registrations.keys.sort.must_equal [@entry_file, @helper_file].sort
      Object.const_defined?(:Helper).must_equal false

      write_app('v2')
      candidate = ru.prepare_candidate
      candidate.version.must_equal 3
      ru.adopt_candidate(candidate)
      ru.call({:id => 3}).must_equal [3, 'v2']
    end

    it "rejects a fully prepared candidate without disturbing the active version" do
      write_app('v1')
      ru = build_unreloader
      ru.require @entry_file
      ru.call({:id => 1}).must_equal [1, 'v1']

      write_app('v2')
      candidate = ru.prepare_candidate
      ru.reject_candidate(candidate)
      ru.version.must_equal 1
      ru.call({:id => 2}).must_equal [2, 'v1']
      ru.unloads.last.reason.must_equal :rejected
      ru.registrations.keys.sort.must_equal [@entry_file, @helper_file].sort

      candidate = ru.prepare_candidate
      ru.adopt_candidate(candidate)
      ru.call({:id => 3}).must_equal [3, 'v2']
    end

    it "supports automatic reloading with approval, rejecting and retrying without losing the active version" do
      write_app('v1')
      approve = true
      ru = build_unreloader(:approve => proc{|_candidate| approve})
      ru.require @entry_file
      ru.call({:id => 1}).must_equal [1, 'v1']

      write_app('v2')
      ru.reload!
      ru.version.must_equal 2
      ru.call({:id => 2}).must_equal [2, 'v2']

      write_app('v3')
      approve = false
      ru.reload!
      ru.version.must_equal 2
      ru.call({:id => 3}).must_equal [3, 'v2']
      ru.unloads.last.version.must_equal 3
      ru.unloads.last.reason.must_equal :rejected

      approve = true
      ru.reload!
      ru.version.must_equal 4
      ru.call({:id => 4}).must_equal [4, 'v3']
    end

    it "supports a failed automatic reload followed by a good retry on the next check" do
      write_app('v1')
      ru = build_unreloader
      ru.require @entry_file
      ru.call({:id => 1}).must_equal [1, 'v1']

      write_file(@helper_file, "module Helper; VERSION = 'broken'; end\nraise 'boom'\n")
      proc{ru.reload!}.must_raise RuntimeError
      ru.version.must_equal 1
      ru.call({:id => 2}).must_equal [2, 'v1']
      ru.unloads.last.reason.must_equal :failed

      write_app('v2')
      ru.reload!
      ru.version.must_equal 3
      ru.call({:id => 3}).must_equal [3, 'v2']
    end

    it "has the active version handle require_relative calls made on the first request" do
      write_file(@entry_file, <<~APP)
        class App
          def self.call(env)
            require_relative 'helper' if !defined?(Helper)
            [env[:id], Helper::VERSION]
          end
        end
      APP
      write_file(@helper_file, "module Helper; VERSION = 'lazy1'; end\n")
      ru = build_unreloader
      ru.require @entry_file
      ru.call({:id => 1}).must_equal [1, 'lazy1']
      ru.registrations.keys.sort.must_equal [@entry_file, @helper_file].sort

      write_file(@helper_file, "module Helper; VERSION = 'lazy2'; end\n")
      candidate = ru.prepare_candidate
      candidate.version.must_equal 2
      ru.adopt_candidate(candidate)
      ru.call({:id => 2}).must_equal [2, 'lazy2']
    end

    it "loads require_relative calls from a class body into the candidate namespace" do
      write_file(@entry_file, <<~APP)
        class App
          require_relative 'helper'
          def self.call(env)
            [env[:id], Helper::VERSION]
          end
        end
      APP
      write_file(@helper_file, "module Helper; VERSION = 'body'; end\n")
      ru = build_unreloader
      ru.require @entry_file
      ru.call({:id => 1}).must_equal [1, 'body']
      Object.const_defined?(:App).must_equal false
      Object.const_defined?(:Helper).must_equal false
      ru.registrations.keys.sort.must_equal [@entry_file, @helper_file].sort
    end

    it "switches two named Rack endpoints together" do
      write_app('v1')
      write_file(@admin_file, <<~APP)
        class AdminApp
          def self.call(env)
            [env[:id], Helper::VERSION, :admin]
          end
        end
      APP
      ru = build_unreloader(:entries => ['App', 'AdminApp'])
      ru.require @entry_file
      ru.require @admin_file
      projects = ru.endpoint('App')
      admin = ru.endpoint('AdminApp')
      projects.call(:id => 1).must_equal [1, 'v1']
      admin.call(:id => 1, :admin => true).must_equal [1, 'v1', :admin]
      ru.version.must_equal 1

      write_app('v2')
      candidate = ru.prepare_candidate
      ru.adopt_candidate(candidate)
      projects.call(:id => 2).must_equal [2, 'v2']
      admin.call(:id => 2, :admin => true).must_equal [2, 'v2', :admin]
      ru.registrations.keys.sort.must_equal [@entry_file, @admin_file, @helper_file].sort
    end

    it "preserves the default loading interface when transactional reloading is not enabled" do
      ru = Rack::Unreloader.new(:reload => false)
      @ru = ru
      Object.const_set(:RU, ru)
      ru.transactional?.must_equal false
      ru.current_candidate.must_be_nil
      ru.version.must_be_nil
      ru.unloads.must_equal []
      ru.registrations.must_equal({})
      ru.endpoint('App').must_be_nil
      ru.reject_candidate(:not_a_candidate).must_be_nil
      write_file(@entry_file, "class App; def self.call(env); :plain; end; end\n")
      ru.require @entry_file
      ru.reload!.must_be_nil
      App.call({}).must_equal :plain
      Object.send(:remove_const, :App)
    end

    it "redirects require_relative from an instance method on the first request" do
      write_file(@entry_file, <<~APP)
        class App
          def call(env)
            require_relative 'helper' if !defined?(Helper)
            [env[:id], Helper::VERSION]
          end

          def self.call(env)
            new.call(env)
          end
        end
      APP
      write_file(@helper_file, "module Helper; VERSION = 'inst1'; end\n")
      ru = build_unreloader
      ru.require @entry_file
      ru.call({:id => 1}).must_equal [1, 'inst1']
      ru.registrations.keys.sort.must_equal [@entry_file, @helper_file].sort

      write_file(@helper_file, "module Helper; VERSION = 'inst2'; end\n")
      candidate = ru.prepare_candidate
      ru.adopt_candidate(candidate)
      ru.call({:id => 2}).must_equal [2, 'inst2']
    end

    it "does not expose candidate constants or registrations through Object" do
      write_app('v1')
      ru = build_unreloader
      ru.require @entry_file
      ru.call({:id => 1}).must_equal [1, 'v1']
      Object.const_defined?(:App).must_equal false
      Object.const_defined?(:Helper).must_equal false
      $LOADED_FEATURES.include?(@helper_file).must_equal false
      $LOADED_FEATURES.include?(@entry_file).must_equal false
      ru.transactional_reloader.leaked_constants.must_equal []

      write_file(@helper_file, "module Helper; VERSION = 'v2'; end\nraise 'bad candidate'\n")
      proc{ru.prepare_candidate}.must_raise RuntimeError
      Object.const_defined?(:App).must_equal false
      Object.const_defined?(:Helper).must_equal false
      ru.transactional_reloader.leaked_constants.must_equal []
    end

    it "waits for all in-flight requests, not just one, before unloading the old version" do
      write_app('v1')
      ru = build_unreloader
      ru.require @entry_file
      ru.call({:id => 1}).must_equal [1, 'v1']

      threads = 2.times.map do |i|
        entered = Queue.new
        release = Queue.new
        thread = Thread.new{ru.call(:id => i + 2, :gate => [entered, release])}
        Timeout.timeout(5){entered.pop}
        [thread, release]
      end

      write_app('v2')
      candidate = ru.prepare_candidate
      ru.adopt_candidate(candidate)
      ru.call({:id => 10}).must_equal [10, 'v2']
      ru.unloads.must_equal []
      ru.version.must_equal 2

      threads.first.last << :continue
      threads.first.first.value.must_equal [2, 'v1']
      threads.first.first.join
      ru.unloads.must_equal []

      threads.last.last << :continue
      threads.last.first.value.must_equal [3, 'v1']
      threads.last.first.join
      Timeout.timeout(5){
        sleep 0.01 until ru.unloads.size == 1
      }
      ru.unloads.first.version.must_equal 1
      ru.version.must_equal 2
    end

    it "keeps the old version serving a request that started before a switch and unloads it after its last request" do
      write_app('v1')
      ru = build_unreloader
      ru.require @entry_file
      ru.call({:id => 1}).must_equal [1, 'v1']

      entered = Queue.new
      release = Queue.new
      old_thread = Thread.new do
        ru.call(:id => 2, :gate => [entered, release])
      end
      Timeout.timeout(5){entered.pop}

      write_app('v2')
      candidate = ru.prepare_candidate
      ru.adopt_candidate(candidate)

      ru.call({:id => 3}).must_equal [3, 'v2']
      ru.unloads.must_equal []

      release << :continue
      Timeout.timeout(5){old_thread.join}
      old_thread.value.must_equal [2, 'v1']

      record = ru.unloads.first
      record.version.must_equal 1
      record.reason.must_equal :superseded
      record.files.sort.must_equal [@entry_file, @helper_file].sort
      ru.version.must_equal 2
      ru.registrations.keys.sort.must_equal [@entry_file, @helper_file].sort
      ru.unloaded?(1).must_equal true
      ru.unloaded?(2).must_equal false
    end
  end
end
