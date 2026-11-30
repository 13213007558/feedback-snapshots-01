# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'dry/monads'"'"'; raise '"'"'fixture'"'"' unless Dry::Monads::Result::Success.new(3).value! == 3; puts '"'"'Local result contract passed'"'"''
```
