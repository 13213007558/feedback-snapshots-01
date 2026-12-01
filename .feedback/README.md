# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'statesman'"'"'; class ReportFlow; include Statesman::Machine; state :draft, initial: true; state :done; transition from: :draft, to: :done; end; flow = ReportFlow.new(Object.new); flow.transition_to!(:done); raise unless flow.current_state == '"'"'done'"'"'; puts '"'"'Local baseline passed'"'"''
```
