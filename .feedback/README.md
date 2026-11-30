# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'csv'"'"'; raise '"'"'fixture assertion failed'"'"' unless (CSV.parse("name,val\na,1\n",headers:true).first['"'"'name'"'"'] == '"'"'a'"'"'); puts '"'"'Local baseline passed'"'"''
```
