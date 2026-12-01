# Local development setup

Ruby 4.0

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'simplecov'"'"'; SimpleCov.command_name('"'"'local fixture'"'"'); raise unless SimpleCov.command_name == '"'"'local fixture'"'"'; puts '"'"'Local baseline passed'"'"''
```
