# frozen_string_literal: true

# Minimal harness for the egress tests, which use an in-memory resolver and
# dialer and so need neither rack nor puma (and therefore not test_helper,
# whose TestServer support pulls puma in).
$LOAD_PATH.unshift File.expand_path('../lib', __dir__)

require 'minitest/autorun'
require 'excon'
require_relative 'support/without_proxy_env'
require_relative 'support/egress_helpers'
