# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'flipper'"'"'; require '"'"'flipper/adapters/memory'"'"'; f = Flipper.new(Flipper::Adapters::Memory.new); f.enable(:fixture); raise unless f.enabled?(:fixture); puts '"'"'Local baseline passed'"'"''
```
