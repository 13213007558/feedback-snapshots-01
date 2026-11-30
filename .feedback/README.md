# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'delayed_job'"'"'; raise '"'"'fixture assertion failed'"'"' unless (defined?(Delayed::Worker)); puts '"'"'Local baseline passed'"'"''
```
