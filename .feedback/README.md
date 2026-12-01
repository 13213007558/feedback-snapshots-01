# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'sinatra/base'"'"'; require '"'"'rack/mock'"'"'; class Report < Sinatra::Base; set :environment, :test; get('"'"'/'"'"') { '"'"'fixture'"'"' }; end; raise unless Rack::MockRequest.new(Report).get('"'"'/'"'"').body == '"'"'fixture'"'"'; puts '"'"'Local baseline passed'"'"''
```
