# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'yard'"'"'; raise '"'"'fixture assertion failed'"'"' unless (YARD::Docstring.new('"'"'A normal method.'"'"').summary == '"'"'A normal method.'"'"'); puts '"'"'Local baseline passed'"'"''
```
