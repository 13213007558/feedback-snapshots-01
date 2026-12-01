# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'fluent/event'"'"'; require '"'"'fluent/time'"'"'; s = Fluent::MultiEventStream.new; s.add(Fluent::EventTime.new(1, 0), {'"'"'message'"'"' => '"'"'fixture'"'"'}); raise unless s.size == 1 && s.to_a.first[1]['"'"'message'"'"'] == '"'"'fixture'"'"'; puts '"'"'Local baseline passed'"'"''
```
