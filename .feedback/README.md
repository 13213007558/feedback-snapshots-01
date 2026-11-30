# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'net/ftp'"'"'; raise '"'"'fixture assertion failed'"'"' unless (Net::FTP.new.passive == true); puts '"'"'Local baseline passed'"'"''
```
