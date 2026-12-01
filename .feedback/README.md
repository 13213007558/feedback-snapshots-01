# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'resque'"'"'; require '"'"'mock_redis'"'"'; Resque.redis = MockRedis.new; Resque.push(:fixtures, {'"'"'class'"'"'=>'"'"'FixtureJob'"'"', '"'"'args'"'"'=>[42]}); raise unless Resque.size(:fixtures) == 1 && Resque.pop(:fixtures)['"'"'args'"'"'] == [42]; puts '"'"'Local baseline passed'"'"''
```
