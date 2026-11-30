# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'sequel'"'"'; raise '"'"'fixture assertion failed'"'"' unless (Sequel.mock[:demo].where(id: 1).sql.include?('"'"'WHERE'"'"')); puts '"'"'Local baseline passed'"'"''
```
