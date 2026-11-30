# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'async/websocket'"'"'; raise '"'"'fixture assertion failed'"'"' unless (defined?(Async::WebSocket)); puts '"'"'Local baseline passed'"'"''
```
