# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'cgi'"'"'; require '"'"'globalid'"'"'; value = GlobalID.parse('"'"'gid://local/Report/1'"'"'); raise unless value.model_name == '"'"'Report'"'"' && value.model_id == '"'"'1'"'"'; puts '"'"'Local baseline passed'"'"''
```
