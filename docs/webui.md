
# Sidekiq 8.0 Web Configuration

## Quick Jump
<!--toc:start-->
- [Sidekiq 8.0 Web](#sidekiq-80-web)
- [The Problem](#the-problem)
- [The Solution](#the-solution)
<!--toc:end-->

Sidekiq 8.0 revises how Sidekiq::Web is configured.

# The Problem

Before 8.0, Sidekiq used global class-methods on the Sidekiq::Web class to access and configure various options.
The lack of idiomatic API made me hesitant to add more configuration knobs to Sidekiq::Web.

```ruby
Sidekiq::Web.app_link "https://acmecorp.com"
Sidekiq::Web.register MyExtension
Sidekiq::Web.use Some::Rack::Middleware
```

# The Solution

## Sidekiq::Web::Config

The above API is essentially wrapped in a `configure` block. You can:

1. Register 3rd party Web UI extensions
2. Allow you to add Rack middleware for authentication or authorization
3. Configure minor UI tweaks

```ruby
require "sidekiq/web"
Sidekiq::Web.configure do |config|
  config.register(MyExtension, name: "myext", tab: "TabName", index: "tabpage/")
  config.use Some::Rack::Middleware
  config.app_url "https://acmecorp.com" # Adds "Back to App" button in the UI
end
```

See `lib/sidekiq/web/config.rb` for options.

### Scoping an install

`register` publishes three surfaces: the navigation menu (`:menu`), the
extension's HTTP endpoints (`:routes`) and its static/localization files
(`:assets`). A full install grants all three, which is the default and keeps
existing registrations unchanged. A mounter that wants a narrower install can
pass `capabilities:` explicitly. This is useful when an extension's help
resources are ready to publish but its operational endpoints still need
separate approval.

A public install grants only the help surfaces. The extension's `registered`
hook is never called, so its endpoints do not exist; its menu tab and static
files do:

```ruby
Sidekiq::Web.configure do |config|
  config.register(HelpExtension, name: "help", tab: "Help", index: "help/guide.html",
    root_dir: HelpExtension::ROOT, asset_paths: ["pages"],
    capabilities: %i[menu assets])
end
```

An internal install of the same extension uses the existing rules, i.e. the
default full scope:

```ruby
Sidekiq::Web.configure do |config|
  config.register(HelpExtension, name: "help", tab: "Help", index: "help",
    root_dir: HelpExtension::ROOT, asset_paths: ["pages"])
end
```

Each process should pick one of these installs. Registering the same extension
twice in one process is not an "upgrade": the second call adds to the shared
tabs and route table, so the first call's narrower scope no longer applies.

Registration is transactional. If a call raises partway through (for example
inside `registered`), everything that call added is removed before the error
is re-raised: tabs, locale paths, asset middleware and routes. Extensions
registered earlier, including a full install of the same extension, are left
untouched. Unknown capability names raise `ArgumentError` before any state is
changed.

## Web UI Extensions

There is a sample Web UI extension in `examples/webui-ext` which shows you how to build your own UI extension.
Sidekiq 8.0 took a number of steps to improve security.

### Parameters

Starting in 8.0 we distinguish between URL parameters (query parameters) and route parameters (variables in the URL).
Assume your extension has an endpoint like so:

```ruby
# https://acmecorp.com/sidekiq/batches/b-123abc?size=10
get "/batches/:bid" do
  route_params(:bid) # => "b-123abc"
  url_params("size") # => "10"
end
```

Note that each param type uses Strings or Symbols so you can't mistake one for the other.
This ensures an attacker can't override the `bid` by adding a query parameter.

https://acmecorp.com/sidekiq/batches/b-123abc?size=10&bid=b-456def

### Assets

Sidekiq::Web 8.0 further locks down its Content-Security-Policy by requiring all assets to tag themselves with a per-request nonce, which makes it impossible to inject a malicious asset via XSS.

This can be done automatically for you by using the new `stylesheet_tag` or `script_tag` helpers in `lib/sidekiq/web/helpers.rb`.