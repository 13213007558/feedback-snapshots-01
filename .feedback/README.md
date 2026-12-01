# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'logger'"'"'; require '"'"'stringio'"'"'; io = StringIO.new; Logger.new(io).info('"'"'fixture'"'"'); raise unless io.string.include?('"'"'fixture'"'"'); puts '"'"'Local baseline passed'"'"''
```
