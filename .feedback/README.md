# Initial workspace

Upstream commit 5d1991360faa034944fa709e377dcad87b200ba5.

The commands below exercise the upstream library with a small temporary input.

Use the installed Ruby 3.3 gems. Exact versions are listed in `.feedback/gems.lock.txt`.

For live tracing or service cutover, see `.feedback/LAB.md`.

```sh
bash .feedback/ruby-env.sh .feedback/smoke.rb
```

## Live request-body timeout check

`.feedback/verify_tuning.rb` starts one live Puma server in-process and checks
the two client classes from the report: complete requests that half-close and
wait for a response, and sockets that stall mid-body. It tightens the timeout
through the control app on the same PID, then measures descriptor recovery and
short-request P99.

```sh
bash .feedback/ruby-env.sh .feedback/verify_tuning.rb
# or in the Linux lab:
python3 .feedback/lab.py -- bash -lc 'cd /work && ruby -Ilib .feedback/verify_tuning.rb'
```
