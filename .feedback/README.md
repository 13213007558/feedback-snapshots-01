# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'mustermann'"'"'; p = Mustermann.new('"'"'/reports/:id'"'"'); raise unless p.params('"'"'/reports/42'"'"') == {'"'"'id'"'"' => '"'"'42'"'"'}; puts '"'"'Local baseline passed'"'"''
```
