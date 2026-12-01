# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'rack/cache'"'"'; result = Rack::Cache::Response.new(200, {'"'"'cache-control'"'"' => '"'"'max-age=60'"'"'}, ['"'"'ok'"'"']); raise unless result.cacheable?; puts '"'"'Local baseline passed'"'"''
```
