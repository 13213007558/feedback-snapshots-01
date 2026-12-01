# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'dry/transformer'"'"'; raise unless Dry::Transformer::HashTransformations.rename_keys({prev: 1}, {prev: :new}) == {new: 1}; puts '"'"'Local baseline passed'"'"''
```
