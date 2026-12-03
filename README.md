# URI

[![CI](https://github.com/ruby/uri/actions/workflows/test.yml/badge.svg)](https://github.com/ruby/uri/actions/workflows/test.yml)
[![Yard Docs](https://img.shields.io/badge/docs-exist-blue.svg)](https://ruby.github.io/uri/)

URI is a module providing classes to handle Uniform Resource Identifiers [RFC3986](http://tools.ietf.org/html/rfc3986).

## Features

* Uniform way of handling URIs.
* Flexibility to introduce custom URI schemes.
* Flexibility to have an alternate URI::Parser (or just different patterns and regexp's).

## Installation

Add this line to your application's Gemfile:

```ruby
gem 'uri'
```

And then execute:

    $ bundle

Or install it yourself as:

    $ gem install uri

## Usage

```ruby
require 'uri'

uri = URI("http://foo.com/posts?id=30&limit=5#time=1305298413")
#=> #<URI::HTTP http://foo.com/posts?id=30&limit=5#time=1305298413>

uri.scheme    #=> "http"
uri.host      #=> "foo.com"
uri.path      #=> "/posts"
uri.query     #=> "id=30&limit=5"
uri.fragment  #=> "time=1305298413"

uri.to_s      #=> "http://foo.com/posts?id=30&limit=5#time=1305298413"
```

### Shareable references

A ticket system can ask a URI for a reference that is safe to share.  The
reference writes a *public label* into the ticket (only the components the
profile allows to be shown) and, separately, a keyed *correlation identifier*
derived from the fields that identify the resource:

```ruby
require 'uri'

profile = URI::SharedReference::HTTPSProfile.new(
  public_query_keys: %w[tab view],   # names only; values are never shown
  identity_query_keys: %w[case]      # values used for duplicate grouping
)

team = URI::SharedReference::Team.new(
  'helpdesk', secret: 'team-only-key', authorization_version: 'grant-2026-11'
)

uri = URI.parse('https://support.example.test/cases/4711?case=4711&tab=notes&trace=internal')
ref = uri.shared_reference(team: team, profile: profile)

ref.public_label   #=> "https://support.example.test/cases/4711?tab"
ref.to_ticket      #=> {"label" => ..., "correlation_id" => "usr1_...", ...}
uri.to_s           #=> unchanged; keep using this object to connect
```

The identifier changes when an identity field changes, when the issuing team
changes (different teams cannot correlate each other's records), when the
purpose changes, and after a team installs a new authorization version.  LDAP
searches use `URI::SharedReference::LDAPProfile`, whose public components are
`dn`, `attributes`, and `scope`; `filter` and `extensions` can contribute to
the identifier but are never displayed.

## Development

After checking out the repo, run `bin/setup` to install dependencies. Then, run `rake test` to run the tests. You can also run `bin/console` for an interactive prompt that will allow you to experiment.

To install this gem onto your local machine, run `bundle exec rake install`. To release a new version, update the version number in `version.rb`, and then run `bundle exec rake release`, which will create a git tag for the version, push git commits and tags, and push the `.gem` file to [rubygems.org](https://rubygems.org).

## Contributing

Bug reports and pull requests are welcome on GitHub at https://github.com/ruby/uri.
