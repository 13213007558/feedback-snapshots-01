# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'rspec/mocks/standalone'"'"'; RSpec::Mocks.with_temporary_scope do; o = Object.new; def o.answer; 0; end; allow(o).to receive(:answer).and_return(42); raise unless o.answer == 42; end; puts '"'"'Local baseline passed'"'"''
```
