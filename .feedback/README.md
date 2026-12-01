# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'roda'"'"'; require '"'"'rack/mock'"'"'; class Report < Roda; route { |r| r.root { '"'"'fixture'"'"' } }; end; raise unless Rack::MockRequest.new(Report.app).get('"'"'/'"'"').body == '"'"'fixture'"'"'; puts '"'"'Local baseline passed'"'"''
```
