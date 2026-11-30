# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'net/pop'"'"'; raise '"'"'fixture assertion failed'"'"' unless (Net::POP3.new('"'"'example.test'"'"').address == '"'"'example.test'"'"'); puts '"'"'Local baseline passed'"'"''
```
