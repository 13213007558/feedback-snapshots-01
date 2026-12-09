# frozen_string_literal: true

module Rack
  # Rack::Lock locks every request inside a mutex, so that every request
  # will effectively be executed synchronously.
  #
  # The mutex is only held while the underlying application is invoked. It is
  # released before the response body is streamed back to the client. This
  # serializes access to the application (and any shared state it touches)
  # without allowing a slow response body to block every other request for the
  # duration of its transfer.
  class Lock
    def initialize(app, mutex = Mutex.new)
      @app, @mutex = app, mutex
    end

    def call(env)
      @mutex.lock
      begin
        @app.call(env)
      ensure
        unlock
      end
    end

    private

    def unlock
      @mutex.unlock
    end
  end
end
