# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'net/scp'"'"'; raise '"'"'fixture assertion failed'"'"' unless (defined?(Net::SCP)); puts '"'"'Local baseline passed'"'"''
```
