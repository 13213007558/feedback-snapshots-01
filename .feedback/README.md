# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'dry/types'"'"'; raise '"'"'fixture assertion failed'"'"' unless (Dry::Types['"'"'coercible.integer'"'"'].call('"'"'3'"'"') == 3); puts '"'"'Local baseline passed'"'"''
```
