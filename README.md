# Net::SCP

***Please note: this project is in maintenance mode. It is not under active
development but pull requests are very much welcome. Just be sure to include
tests! -- delano***

*   Docs: http://net-ssh.github.io/net-scp
*   Issues: https://github.com/net-ssh/net-scp/issues
*   Codes: https://github.com/net-ssh/net-scp
*   Email: net-ssh@solutious.com


*As of v1.0.5, all gem releases are signed. See INSTALL.*

## DESCRIPTION:

Net::SCP is a pure-Ruby implementation of the SCP protocol. This operates over
SSH (and requires the Net::SSH library), and allows files and directory trees
to be copied to and from a remote server.

## FEATURES/PROBLEMS:

*   Transfer files or entire directory trees to or from a remote host via SCP
*   Can preserve file attributes across transfers
*   Can download files in-memory, or direct-to-disk
*   Support for SCP URI's, and OpenURI


## SYNOPSIS:

In a nutshell:

```ruby
require 'net/scp'

# upload a file to a remote server
Net::SCP.upload!("remote.host.com", "username",
  "/local/path", "/remote/path",
  :ssh => { :password => "password" })

# upload recursively
Net::SCP.upload!("remote.host", "username", "/path/to/local", "/path/to/remote",
   :ssh => { :password => "foo" }, :recursive => true)

# download a file from a remote server
Net::SCP.download!("remote.host.com", "username",
  "/remote/path", "/local/path",
  :ssh => { :password => "password" })

# download with the bandwidth limited to 400 Kbit/s, like `scp -l 400`
Net::SCP.download!("remote.host.com", "username",
  "/remote/path", "/local/path",
  :ssh => { :password => "password" }, :limit => 400)

# download a file to an in-memory buffer
data = Net::SCP::download!("remote.host.com", "username", "/remote/path")

# use a persistent connection to transfer files
Net::SCP.start("remote.host.com", "username", :password => "password") do |scp|
  # upload a file to a remote server
  scp.upload! "/local/path", "/remote/path"

  # upload from an in-memory buffer
  scp.upload! StringIO.new("some data to upload"), "/remote/path"

  # run multiple downloads in parallel
  d1 = scp.download("/remote/path", "/local/path")
  d2 = scp.download("/remote/path2", "/local/path2")
  [d1, d2].each { |d| d.wait }
end

# You can also use open-uri to grab data via scp:
require 'uri/open-scp'
data = open("scp://user@host/path/to/file.txt").read
```

The remote path is escaped for a POSIX shell, except that a leading `~` or
`~/` is left for the remote shell to expand to the home directory (`~user/` is
not expanded). Use the `quote:` option of `upload`/`download` for other
servers:

```ruby
# Win32-OpenSSH (cmd.exe or PowerShell): the path is double-quoted and "\" becomes "/".
# Paths containing ", $, `, %, !, curly quotes, CR, LF or NUL raise ArgumentError.
scp.upload! "/local/path", "C:\\Program Files\\App\\file.txt", quote: :windows

# Servers that don't run a shell (MikroTik and other appliances): the path is
# sent unchanged. Never use this with untrusted paths.
scp.download! "flash/backup.rsc", "/local/backup.rsc", quote: :none

# Or quote it yourself
scp.upload! "/local/path", remote, quote: ->(path) { "'#{path}'" }
```

## Controlling preserved file times

`:preserve => true` keeps the file's own atime/mtime on upload and applies the
times the peer sends on download (the usual `scp -p` behavior). When the real
build and access times must stay internal, declare an explicit time rule per
direction with `:time_policy` (a `Net::SCP::TimePolicy` or a hash) or with the
direction-specific `:upload_time_rule` / `:download_time_rule` options (aliases
`:upload_times`, `:download_times`, `:upload_time_policy`,
`:download_time_policy`).

```ruby
require 'net/scp'

# Only these approved, fictional times may be disclosed to the external archive.
disclosed = { mtime: Time.utc(2026, 1, 1), atime: Time.utc(2026, 1, 1) }
policy = Net::SCP::TimePolicy.new(
  upload:   disclosed,          # send a T record carrying exactly these times
  download: :ignore             # never write ordinary remote T times locally
)

Net::SCP.start("archive.example", "archive", :ssh => { :key => "~/.ssh/id" }) do |scp|
  # The executable bit (mode 0755) is announced in the C directive and kept
  # regardless of the time rule; the artifact's real build times are not sent.
  scp.upload! "build/artifact.sh", "releases/artifact.sh", time_policy: policy

  # On a later pull-back, a peer that still sends ordinary T times is ignored
  # by the local :ignore rule; the downloaded file keeps its creation times and
  # its execute mode.
  scp.download! "releases/artifact.sh", "local/artifact.sh", time_policy: policy

  # Choose the download rule independently per call:
  scp.download! "releases/artifact.sh", "local/keep-remote.sh",
                download_times: :preserve              # apply the peer's T times
  scp.download! "releases/artifact.sh", "local/approved.sh",
                download_times: { mtime: Time.utc(2026, 7, 1),
                                  atime: Time.utc(2026, 7, 1) }  # approved override
end
```

Rule specs accept `:none`/`:ignore`/`:discard` (no times), `:preserve`/
`:source`/`:remote` (the file's own or the peer's times), a `Time`, a
`[mtime, atime]` pair (Times or integer epochs; a four-element T-order array
`[m_s, m_us, a_s, a_us]` also works), or a `{ mtime:, atime: }` hash (string
keys and `:modified`/`:accessed` aliases are accepted).

An incomplete approval scope is rejected before any channel opens with
`Net::SCP::TimePolicyError` (a `Net::SCP::Error` subclass) carrying a stable
`code`: `:missing_declared_times` for a fixed rule without its times, or
`:incomplete_scope` (with `missing: [:upload]`/`[:download]`) when a shared
`:time_policy` does not cover the direction being transferred.

A dependency-free local-channel-substitute end-to-end check (socket pair plus
an in-process SCP peer, an executable fixture with fictional times, wire T
records, downloaded mode/times and peer ACKs) lives at
`test/local_channel_time_acceptance.rb` and runs with the bundled Ruby 3.3
environment:

```sh
sh .feedback/ruby-env.sh ruby test/local_channel_time_acceptance.rb
```

For more information, see Net::SCP.

## REQUIREMENTS:

*   Net::SSH 2

If you wish to run the tests, you'll also need:

*   Echoe (for Rakefile use)
*   Mocha (for tests)


## INSTALL:

*   ```gem install net-scp (might need sudo privileges)```


However, in order to be sure the code you're installing hasn't been tampered
with, it's recommended that you verify the
[signature](http://docs.seattlerb.org/rubygems/Gem/Security.html). To do this,
you need to add my public key as a trusted certificate (you only need to do
this once):

```sh
# Add the public key as a trusted certificate
# (You only need to do this once)
$ curl -O https://raw.githubusercontent.com/net-ssh/net-ssh/master/net-ssh-public_cert.pem
$ gem cert --add net-ssh-public_cert.pem
```

Then- when installing the gem - do so with high security:

    $ gem install net-scp -P HighSecurity

If you don't add the public key, you'll see an error like "Couldn't verify
data signature". If you're still having trouble let me know and I'll give you
a hand.

Or, you can do it the hard way (without Rubygems):

*   tar xzf net-scp-*.tgz
*   cd net-scp-*
*   ruby setup.rb config
*   ruby setup.rb install (might need sudo privileges)

## Security contact information

See [SECURITY.md](SECURITY.md)

## LICENSE:

(The MIT License)

Copyright (c) 2008 Jamis Buck <jamis@37signals.com>

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the 'Software'), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED 'AS IS', WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
