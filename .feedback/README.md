# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'ipaddr'"'"'; raise '"'"'fixture assertion failed'"'"' unless (IPAddr.new('"'"'192.0.2.0/24'"'"').include?('"'"'192.0.2.3'"'"')); puts '"'"'Local baseline passed'"'"''
```
