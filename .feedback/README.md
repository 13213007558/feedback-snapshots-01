# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'dry/system'"'"'; container=Class.new(Dry::System::Container); container.register(:fixture,42); raise '"'"'fixture'"'"' unless container[:fixture]==42; puts '"'"'Local container lookup passed'"'"''
```
