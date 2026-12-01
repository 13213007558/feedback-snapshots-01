# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'concurrent'"'"'; value = Concurrent::Atom.new(1); value.swap { |n| n + 1 }; raise unless value.value == 2; puts '"'"'Local baseline passed'"'"''
```
