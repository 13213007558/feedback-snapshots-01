# frozen_string_literal: true

require "redis_client/connection_mixin"

# A fully in-memory Redis transport. It never opens a socket: every command is
# recorded and a canned reply is produced. It is enough to assert which logical
# database the client operates on by observing the SELECT commands it sends.
module FakeTransport
  # Records every command actually sent, together with the logical database the
  # connection believes it is on at the time the command was written.
  class Recorder
    attr_reader :commands, :connections, :current_db, :selected_dbs
    attr_accessor :fail_next_connect

    def initialize
      @commands = []
      @connections = []
      @selected_dbs = []
      @current_db = 0
      @fail_next_connect = false
      @mutex = Mutex.new
    end

    def connection_opened(database)
      @mutex.synchronize do
        @connections << database
        @current_db = database
      end
    end

    def record(command)
      @mutex.synchronize do
        if command.first == "SELECT"
          @current_db = Integer(command[1])
          @selected_dbs << @current_db
        end
        @commands << { command: command.dup, db: @current_db }
      end
    end

    def command_names
      @commands.map { |entry| entry[:command].first }
    end

    def select_commands
      @commands.select { |entry| entry[:command].first == "SELECT" }
    end

    def reset!
      @commands.clear
      @connections.clear
      @selected_dbs.clear
      @current_db = 0
      @fail_next_connect = false
    end
  end

  # An anonymous driver class is built per test so that each one captures its
  # own Recorder while still quacking like a connection driver.
  def self.build_driver(recorder)
    Class.new do
      include RedisClient::ConnectionMixin

      define_singleton_method(:ssl_context) { |ssl_params| ssl_params }

      define_method(:initialize) do |config, connect_timeout:, read_timeout:, write_timeout:|
        super(config)
        @recorder = recorder
        @reply_queue = []
        open_connection
      end

      define_method(:connected?) { @connected == true }

      define_method(:read_timeout=) { |_timeout| }
      define_method(:write_timeout=) { |_timeout| }

      define_method(:close) do
        @connected = false
        @reply_queue = []
        @pending_reads = 0
      end

      define_method(:reconnect) do
        close
        open_connection
        self
      end

      define_method(:write) do |command|
        @reply_queue << FakeTransport.reply_for(command)
        @recorder.record(command)
      end

      define_method(:write_multi) do |commands|
        commands.each do |command|
          @reply_queue << FakeTransport.reply_for(command)
          @recorder.record(command)
        end
        nil
      end

      define_method(:read) do |_timeout = nil|
        @reply_queue.shift
      end

      define_method(:measure_round_trip_delay) do
        0
      end

      define_method(:open_connection) do
        if @recorder.fail_next_connect
          @recorder.fail_next_connect = false
          raise RedisClient::CannotConnectError, "simulated connection failure"
        end
        @server_key = config.server_key
        @connected = true
        @recorder.connection_opened(config.db)
      end
    end
  end

  def self.reply_for(command)
    case command.first
    when "HELLO" then { "server" => "redis", "proto" => 3 }
    when "SELECT" then "OK"
    when "PING" then "PONG"
    when "SET" then "OK"
    when "GET" then nil
    when "CLIENT" then "OK"
    else "OK"
    end
  end
end
