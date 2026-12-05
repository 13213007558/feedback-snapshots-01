#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
if [ -x .feedback/ruby-env.sh ]; then
  sh .feedback/ruby-env.sh ruby -W0 -Ilib acceptance/transaction_hook_attribution.rb
else
  ruby -W0 -Ilib acceptance/transaction_hook_attribution.rb
fi
