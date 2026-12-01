# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require_relative '"'"'./lib/rubygems/version'"'"'; version = Gem::Version.new('"'"'1.2'"'"'); raise unless version < Gem::Version.new('"'"'1.3'"'"') && Gem::Version.instance_method(:initialize).source_location.first.include?(Dir.pwd); puts '"'"'Local baseline passed'"'"''
```
