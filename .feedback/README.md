# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'resolv'"'"'; raise '"'"'fixture assertion failed'"'"' unless (Resolv::DNS::Name.create('"'"'example.test.'"'"').absolute?); puts '"'"'Local baseline passed'"'"''
```
