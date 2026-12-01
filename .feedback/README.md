# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'strong_migrations'"'"'; StrongMigrations.disable_check(:add_column); raise if StrongMigrations.check_enabled?(:add_column); puts '"'"'Local baseline passed'"'"''
```
