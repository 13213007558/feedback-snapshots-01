# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'rails'"'"'; require '"'"'maintenance_tasks'"'"'; raise unless MaintenanceTasks.tasks_module == '"'"'Maintenance'"'"'; puts '"'"'Local baseline passed'"'"''
```
