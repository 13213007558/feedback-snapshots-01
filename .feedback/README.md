# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'net/ssh'"'"'; raise '"'"'fixture assertion failed'"'"' unless (Net::SSH::Config.for('"'"'example.test'"'"', []).is_a?(Hash)); puts '"'"'Local baseline passed'"'"''
```
