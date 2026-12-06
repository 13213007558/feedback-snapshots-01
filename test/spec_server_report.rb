# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require_relative 'helper'

require 'tmpdir'
require 'fileutils'

describe Rackup::Server::Report do
  # The exact same failure text is raised from two different startup phases:
  # the application loader (a broken config.ru) and the handler selector (a
  # broken handler loaded through the real options parser).
  SHARED_FAILURE_TEXT = "boom: identical failure text".freeze

  def write_config(directory, name = "config.ru", contents = "raise #{SHARED_FAILURE_TEXT.inspect}\n")
    path = File.join(directory, name)
    File.write(path, contents)
    path
  end

  def write_handler(directory, handler_name, contents)
    handler_path = File.join(directory, "rackup", "handler")
    FileUtils.mkdir_p(handler_path)
    File.write(File.join(handler_path, "#{handler_name}.rb"), contents)
  end

  def parse_options(*args)
    Rackup::Server::Options.new.parse!(args)
  end

  def register_noop_handler
    handler_name = "noop_#{Process.pid}_#{object_id}"
    handler = Module.new do
      define_singleton_method(:run) { |app, **options| }
    end
    Rackup::Handler.register(handler_name, handler)
    [handler_name, handler]
  end

  it "is not created when reporting is not requested" do
    Dir.mktmpdir do |directory|
      config = write_config(directory)
      server = Rackup::Server.new(parse_options("-scgi", config))

      server.report.must_be_nil
    end
  end

  it "records an application load failure with a public codename and the internal exception" do
    Dir.mktmpdir do |directory|
      config = write_config(directory)
      report = Rackup::Server::Report.new(codename: "release-alpha")
      options = parse_options("-scgi", config).merge!(
        report: report,
        environment: "none",
      )
      server = Rackup::Server.new(options)

      exception = assert_raises(RuntimeError) { server.start }
      exception.message.must_equal SHARED_FAILURE_TEXT

      report.attempt.must_equal 1
      report.failed_phase.must_equal :app
      report.phases[:config].must_equal :completed
      report.phases[:app].must_equal :failed
      report.phases[:handler].must_be_nil
      report.run_count.must_equal 0

      # The internal branch keeps the original exception object itself.
      report.failure.must_be_same_as exception
      report.exceptions.last.first.must_equal :app
      report.exceptions.last.last.must_be_same_as exception

      # The configuration actually read is preserved internally.
      report.config.must_equal config

      # The public branch only carries the codename and phase information.
      public_report = report.public_report
      public_report[:codename].must_equal "release-alpha"
      public_report[:failed_phase].must_equal :app
      public_report[:attempt].must_equal 1
      public_report[:run_count].must_equal 0
      public_report.wont_include :exceptions
      public_report.wont_include :failure
      public_report.wont_include :config
      public_report.wont_include :events
      public_report.inspect.wont_include SHARED_FAILURE_TEXT
    end
  end

  it "records a handler selection failure sharing the same failure text as the app loader" do
    Dir.mktmpdir do |directory|
      config = write_config(
        directory,
        "config.ru",
        "run ->(env) { [200, {'content-type' => 'text/plain'}, ['ok']] }\n",
      )
      handler_name = "exploding_#{Process.pid}_#{object_id}"
      write_handler(
        directory,
        handler_name,
        "raise #{SHARED_FAILURE_TEXT.inspect}\n",
      )

      report = Rackup::Server::Report.new
      options = parse_options(
        "-I#{directory}",
        "-s#{handler_name}",
        config,
      ).merge!(report: report, environment: "none")
      server = Rackup::Server.new(options)

      exception = assert_raises(RuntimeError) { server.start }
      exception.message.must_equal SHARED_FAILURE_TEXT

      report.attempt.must_equal 1
      report.failed_phase.must_equal :handler
      report.phases[:config].must_equal :completed
      report.phases[:app].must_equal :completed
      report.phases[:handler].must_equal :failed
      report.run_count.must_equal 0
      report.failure.must_be_same_as exception
      report.config.must_equal config

      public_report = report.public_report
      public_report[:failed_phase].must_equal :handler
      public_report[:codename].must_equal "config"
      public_report.wont_include :exceptions
      public_report.wont_include :config
    ensure
      $LOAD_PATH.delete(directory)
      Rackup::Handler.instance_variable_get(:@handlers).delete(handler_name.to_sym)
    end
  end

  it "completes every pre-run phase and enters run exactly once via a non-listening handler" do
    Dir.mktmpdir do |directory|
      config = write_config(
        directory,
        "config.ru",
        "run ->(env) { [200, {'content-type' => 'text/plain'}, ['ok']] }\n",
      )
      handler_name = "double_#{Process.pid}_#{object_id}"
      run_calls = []
      handler = Module.new do
        define_singleton_method(:run) do |app, **options|
          run_calls << [app, options]
          :ran
        end
      end
      Rackup::Handler.register(handler_name, handler)

      report = Rackup::Server::Report.new(codename: "release-bravo")
      options = parse_options("-s#{handler_name}", config).merge!(
        report: report,
        environment: "none",
      )
      server = Rackup::Server.new(options)

      result = server.start

      result.must_equal :ran

      # All pre-run phases completed for this single attempt.
      report.attempt.must_equal 1
      report.failed_phase.must_be_nil
      report.failure.must_be_nil
      Rackup::Server::Report::PHASES.each do |phase|
        report.phases[phase].must_equal :completed
      end

      # The handler's run loop was entered exactly once.
      report.run_count.must_equal 1
      run_calls.length.must_equal 1
      run_calls.first.first.must_be_same_as server.send(:wrapped_app)

      # Internal reporting options never leak into the handler's options.
      passed_options = run_calls.first.last
      passed_options.wont_include :report
      passed_options.wont_include :codename

      # The public projection describes the same attempt as the internal one.
      public_report = report.public_report
      public_report[:codename].must_equal "release-bravo"
      public_report[:failed_phase].must_be_nil
      public_report[:run_count].must_equal 1
      public_report[:attempt].must_equal report.attempt

      # The configuration that was actually read is internal information.
      report.config.must_equal config
    ensure
      Rackup::Handler.instance_variable_get(:@handlers).delete(handler_name.to_sym)
    end
  end

  it "derives the codename from the selected config.ru basename by default" do
    handler_name, = register_noop_handler
    Dir.mktmpdir do |directory|
      config = write_config(directory, "line.ru", "run ->(env) { [200, {}, []] }\n")
      report = Rackup::Server::Report.new
      options = parse_options("-s#{handler_name}", config).merge!(report: report)
      server = Rackup::Server.new(options)

      server.start

      report.codename.must_equal "line"
      report.public_report[:codename].must_equal "line"
    ensure
      Rackup::Handler.instance_variable_get(:@handlers).delete(handler_name.to_sym)
    end
  end

  it "builds an internal report when the report option is true" do
    handler_name, = register_noop_handler
    Dir.mktmpdir do |directory|
      config = write_config(directory, "line.ru", "run ->(env) { [200, {}, []] }\n")
      options = parse_options("-s#{handler_name}", config).merge!(
        report: true,
        codename: "explicit-name",
      )
      server = Rackup::Server.new(options)

      server.report.must_be_kind_of Rackup::Server::Report
      server.report.codename.must_equal "explicit-name"

      server.start
      server.report.run_count.must_equal 1
    ensure
      Rackup::Handler.instance_variable_get(:@handlers).delete(handler_name.to_sym)
    end
  end
end
