# Local test setup

From the repository root, install the pinned dependencies and run the focused local baseline.

```sh
BUNDLE_FROZEN=true .feedback/bundle-env install --quiet
.feedback/bundle-env exec ruby -Ilib -Itest -e 'ARGV.each { |path| require_relative path }' test/spec_session_abstract_session_hash.rb test/spec_session_pool.rb
```

Measured on macOS in 0.246 seconds. Tests use local fixtures and require no external service.
