# OmniAuth OAuth2

[![Gem Version](http://img.shields.io/gem/v/omniauth-oauth2.svg)][gem]
[![Ruby](https://github.com/omniauth/omniauth-oauth2/actions/workflows/main.yml/badge.svg)][githubactions]
[![Maintainability](https://qlty.sh/gh/omniauth/projects/omniauth-oauth2/maintainability.svg)][qlty]
[![Coverage Status](http://img.shields.io/coveralls/omniauth/omniauth-oauth2.svg)][coveralls]
[![Duel](https://raw.githubusercontent.com/omniauth/omniauth-oauth2/duel/badge/badge.svg)](https://github.com/omniauth/omniauth-oauth2/actions/workflows/perf.yml)

[gem]: https://rubygems.org/gems/omniauth-oauth2
[githubactions]: https://github.com/omniauth/omniauth-oauth2/actions/workflows/main.yml
[qlty]: https://qlty.sh/gh/omniauth/projects/omniauth-oauth2
[coveralls]: https://coveralls.io/r/omniauth/omniauth-oauth2

This gem contains a generic OAuth2 strategy for OmniAuth. It is meant to serve
as a building block strategy for other strategies and not to be used
independently (since it has no inherent way to gather uid and user info).

## Creating an OAuth2 Strategy

To create an OmniAuth OAuth2 strategy using this gem, you can simply subclass
it and add a few extra methods like so:

```ruby
require 'omniauth-oauth2'

module OmniAuth
  module Strategies
    class SomeSite < OmniAuth::Strategies::OAuth2
      # Give your strategy a name.
      option :name, "some_site"

      # This is where you pass the options you would pass when
      # initializing your consumer from the OAuth gem.
      option :client_options, {:site => "https://api.somesite.com"}

      # You may specify that your strategy should use PKCE by setting
      # the pkce option to true: https://tools.ietf.org/html/rfc7636
      option :pkce, true

      # These are called after authentication has succeeded. If
      # possible, you should try to set the UID without making
      # additional calls (if the user id is returned with the token
      # or as a URI parameter). This may not be possible with all
      # providers.
      uid{ raw_info['id'] }

      info do
        {
          :name => raw_info['name'],
          :email => raw_info['email']
        }
      end

      extra do
        {
          'raw_info' => raw_info
        }
      end

      def raw_info
        @raw_info ||= access_token.get('/me').parsed
      end
    end
  end
end
```

That's pretty much it!

## Strict callback

Set `option :strict_callback, true` when nothing downstream may treat the
token exchange alone as a successful sign-in. In a normal callback OmniAuth
sets `omniauth.auth` before the app runs. In a strict callback the strategy
first calls your `raw_info` with the new token, and sets `omniauth.auth`
only once the profile makes the auth hash valid. Until then, the rest of the
Rack middleware stack and the app see only the session committed before the
callback; the strategy itself still uses the new token to fetch the profile.

```ruby
class SomeSite < OmniAuth::Strategies::OAuth2
  option :strict_callback, true

  uid { raw_info["id"] }
  info { {:name => raw_info["name"]} }

  def raw_info
    @raw_info ||= access_token.get("/me").parsed
  end
end
```

A `raw_info` that is missing or empty, or an auth hash that is not valid,
fails the callback with `:missing_info`. A profile request that times out or
cannot connect fails with `:timeout` or `:failed_to_connect`, the same as
the token request. Any failure removes the sign-in the attempt stored. With
`:strict_callback` off (the default), callbacks keep their previous
behavior.

## Supported Ruby Versions

OmniAuth OAuth2 is tested on Ruby 2.5 through 4.0, JRuby, and TruffleRuby,
on Linux and macOS.
