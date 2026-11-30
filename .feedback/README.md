# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'async/pool'"'"'; raise '"'"'fixture assertion failed'"'"' unless (defined?(Async::Pool::Controller)); puts '"'"'Local baseline passed'"'"''
```
