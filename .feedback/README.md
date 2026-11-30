# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'blind_index'"'"'; raise '"'"'fixture assertion failed'"'"' unless (defined?(BlindIndex)); puts '"'"'Local baseline passed'"'"''
```
