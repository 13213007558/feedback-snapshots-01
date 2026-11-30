# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'net/imap'"'"'; raise '"'"'fixture assertion failed'"'"' unless (Net::IMAP::SequenceSet[1,2,3].to_s == '"'"'1:3'"'"'); puts '"'"'Local baseline passed'"'"''
```
