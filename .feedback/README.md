# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'sqlite3'"'"'; db = SQLite3::Database.new('"'"':memory:'"'"'); raise unless db.get_first_value('"'"'select 42'"'"') == 42; db.close; puts '"'"'Local baseline passed'"'"''
```
