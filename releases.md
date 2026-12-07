# Releases

All notable changes to this project will be documented in this file. For info on how to format all future additions to this file please reference [Keep A Changelog](https://keepachangelog.com/en/1.0.0/).

## Unreleased

  - Record the launch identity in PID files (`started_at` and `token` after the PID) and only remove the file on exit when it still belongs to that launch. This prevents an old instance's cleanup from deleting a PID file which a newer instance has taken over, and lets maintenance programs tell which launch a record describes.

## v2.2.1

  - Try to require `webrick` and `rackup/handler/webrick` by default, for compatibility with code that expects them to be available.

## v2.2.0

  - Remove old rack shims.
  - Remove `webrick` dependency.

## v2.1.0

  - Correctly support streaming responses with `webrick`.

## v2.0.0

  - Initial release and migration of code from `rack`.

## v1.0.1

  - Fix `rackup.rb` invalid requires.

## v1.0.0

  - Initial release of empty shim for Rack v2.
