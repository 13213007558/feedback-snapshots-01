# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'nori'"'"'; raise unless Nori.new.parse('"'"'<report><name>fixture</name></report>'"'"')['"'"'report'"'"']['"'"'name'"'"'] == '"'"'fixture'"'"'; puts '"'"'Local baseline passed'"'"''
```
