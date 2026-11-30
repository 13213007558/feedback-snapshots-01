# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'uri'"'"'; raise '"'"'fixture assertion failed'"'"' unless (URI.parse('"'"'https://example.test/path'"'"').host == '"'"'example.test'"'"'); puts '"'"'Local baseline passed'"'"''
```
