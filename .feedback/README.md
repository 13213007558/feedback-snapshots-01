# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'redis'"'"'; raise '"'"'fixture assertion failed'"'"' unless (Redis.new(url: '"'"'redis://127.0.0.1:6379'"'"').connection[:port] == 6379); puts '"'"'Local baseline passed'"'"''
```
