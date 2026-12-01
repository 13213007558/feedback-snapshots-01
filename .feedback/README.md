# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'config'"'"'; c = Config::Options.new; c.add_source!({report: {enabled: true}}); c.reload!; raise unless c.report.enabled; puts '"'"'Local baseline passed'"'"''
```
