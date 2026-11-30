# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'redis_client'"'"'; raise '"'"'fixture assertion failed'"'"' unless (RedisClient.config(url: '"'"'redis://127.0.0.1:6379/1'"'"').db == 1); puts '"'"'Local baseline passed'"'"''
```
