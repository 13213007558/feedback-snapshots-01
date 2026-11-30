# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'protocol/http1'"'"'; raise '"'"'fixture assertion failed'"'"' unless (defined?(Protocol::HTTP1)); puts '"'"'Local baseline passed'"'"''
```
