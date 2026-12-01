# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'dry/effects'"'"'; raise unless Dry::Effects.State(:number).is_a?(Module); puts '"'"'Local baseline passed'"'"''
```
