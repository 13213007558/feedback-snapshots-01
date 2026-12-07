# Rackup

`rackup` provides a command line interface for running a Rack-compatible application. It also provides a generic interface for starting a `rack`-compatible server: `Rackup::Handler`. It is not designed for production use.

[![Development Status](https://github.com/rack/rackup/workflows/Test/badge.svg)](https://github.com/rack/rackup/actions?workflow=Test)

## Installation

``` bash
-- For Puma
$ gem install rackup puma

-- For Falcon
$ gem install rackup falcon
```

## Usage

In a directory with your `config.ru` simply run the command:

``` bash
$ rackup
```

Your application should now be available locally, typically `http://localhost:9292`.

### PID file

Pass `--pid FILE` (or `:pid`) to record the running server:

``` bash
$ rackup --pid /tmp/rackup.pid
```

The first line is the process ID, so existing tools that only read the PID keep working. The remaining lines identify the launch:

``` text
12345
started_at=2026-12-07T10:00:00.123456+08:00
token=9f86d081884c7d659a2feaa0c55ad015
```

`token` is unique per launch. It lets an older instance distinguish its own record from one which a newer instance has already taken over. On startup and shutdown, `Rackup::Server`:

- serializes checks and writes with a sibling `FILE.lock` file;
- removes a record only when the recorded PID is no longer running;
- on exit, removes the record only when both the PID and token still match the launch that wrote it, so a late cleanup cannot delete a newer instance's file.

The `.lock` file is only for coordination. Its presence does not mean the server is running, and it is safe to leave in place.

A maintenance program can read the record without starting a server:

``` ruby
require 'rackup/server'

record = Rackup::Server::PidFile.read('/tmp/rackup.pid')

if record && record.running?
  # The process which wrote this record is still running.
  puts "pid=#{record.pid} started_at=#{record.started_at} token=#{record.token}"
else
  # No record, or the recorded process has exited: this launch is stopped.
end
```

The stop criterion for a given launch is either of:

- the PID file is missing (normal shutdown removed it), or
- `record.running?` is `false` (the recorded PID no longer exists).

A record whose `token` differs from the launch you are tracking means the file has been taken over by a newer launch; use the new record instead of treating the old one as running or stopped. If the file still has the same token and `running?` is `true`, the launch is still up.

Example with an isolated temporary directory, without starting a background server:

``` ruby
require 'tmpdir'
require 'securerandom'
require 'rackup/server'

Dir.mktmpdir('rackup-pid-') do |dir|
  pidfile = File.join(dir, 'server.pid')

  # A previous launch exited but left its record behind.
  old = Rackup::Server::PidFile.new(pid: 999_999, started_at: Time.now, token: 'old')
  old.write(pidfile)

  # A new launch takes over the file.
  current = Rackup::Server::PidFile.new(
    pid: Process.pid,
    started_at: Time.now,
    token: SecureRandom.hex(16)
  )
  current.write(pidfile)

  # The old launch's late cleanup must keep the new record.
  old.remove(pidfile) # => false
  Rackup::Server::PidFile.read(pidfile).token == current.token # => true

  # Normal shutdown removes only its own record.
  current.remove(pidfile) # => true
  File.exist?(pidfile) # => false
end
```

### Server Handler

You can also use `Rackup::Handler` to start a server programmatically:

``` ruby
require 'rackup'

# Use the default server:
handler = Rackup::Handler.default
handler.run(app, **options)

# Use a specific server:
handler = Rackup::Handler.get('puma')
handler.run(app, **options)
```

Do not require specific handlers or assume they will exist/work. Instead, use the `default` method to get the best available handler.

## (Soft) Deprecation

For a long time, `rackup` (the executable and implementation) was part of `rack`, and `webrick` was the default server, included with Ruby. It made it easy to run a Rack application without having to worry about the details of the server - great for documentation and demos.

When `webrick` was removed from the Ruby standard library, `rack` started depending on `webrick` as a default server. Every web application and server would pull in `webrick` as a dependency, even if it was not used. To avoid this, the `rackup` component of `rack` was moved to this gem, which depended on `webrick`.

However, many libraries (e.g. `rails`) still depend on `rackup` and end up pulling in `webrick` as a dependency. To avoid this, the decision was made to cut `webrick` as a dependency of `rackup`. This means that `rackup` no longer depends on `webrick`, and you need to install it separately if you want to use it.

As a consequence of this, the value of the `rackup` gem is further diminished. In other words, why would you do this:

``` bash
$ gem install rackup puma
$ rackup ...
```

when you can do this:

``` bash
$ gem install puma
$ puma ...
```

In summary, the maintainers of `rack` recommend the following:

  - Libraries should not depend on `rackup` if possible. `rackup` as an executable made sense when webrick shipped with Ruby, so there was always a fallback. But that hasn't been true since Ruby 3.0.
  - Frameworks and applications should focus on providing `config.ru` files, so that users can use the webserver program of their choice directly (e.g. puma, falcon).
  - There is still some value in the generic `rackup` and `Rackup::Handler` interfaces, but we encourage users to invoke the server command directly if possible.
  - Webrick should be avoided if possible.

## Contributing

We welcome contributions to this project.

1.  Fork it.
2.  Create your feature branch (`git checkout -b my-new-feature`).
3.  Commit your changes (`git commit -am 'Add some feature'`).
4.  Push to the branch (`git push origin my-new-feature`).
5.  Create new Pull Request.
