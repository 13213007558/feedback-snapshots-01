# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'dry/types'"'"'; raise '"'"'fixture assertion failed'"'"' unless (Dry::Types['"'"'coercible.integer'"'"'].call('"'"'3'"'"') == 3); puts '"'"'Local baseline passed'"'"''
```

## Redacted support tickets

`Dry::Types::Support` converts a dry-types schema into redacted support
tickets: each failure keeps its field path, conversion stage and, for sum
types, the failing alternative branch, while raw input values stay in-process
and never reach the serialized ticket. The original raising contract of the
wrapped type is preserved by `Converter#call`.

Run the end-to-end assertions (ordinary defaults input plus an alternative
constructor that raises):

```sh
sh .feedback/ruby-env.sh ruby -Ilib .feedback/support_ticket_demo.rb
```

