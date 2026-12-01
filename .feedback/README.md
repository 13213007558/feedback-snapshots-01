# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'scientist'"'"'; e = Scientist::Default.new('"'"'fixture'"'"'); e.use { 42 }; e.try { 42 }; raise unless e.run == 42; puts '"'"'Local baseline passed'"'"''
```
