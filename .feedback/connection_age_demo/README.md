# R29 connection-max-age acceptance demo

End-to-end verification for the runtime-mutable `--limit-connection-max-age`
boundary shared by the `h11` and `httptools` HTTP backends.

The driver (`run_demo.py`) starts the same ASGI app (`r29_demo_app.py`) as
real Uvicorn subprocesses, one per backend, plus a pristine healthy control
server used for the short-request P99 comparison. It drives raw HTTP/1.1
keep-alive connections and a control file
(`--limit-connection-max-age-control-file`, polled in the serving process) to
apply and withdraw the lifetime online.

Checks per backend:

- the server PID is unchanged across apply and withdraw (same original process);
- short-request P99 overhead versus the pristine control is within 20 ms
  (the policy check is one monotonic read plus arithmetic, ~100 ns);
- a slow streaming response admitted before the shortening delivers its full
  `HEAD`/`TAIL` markers in order after an ~0.8 s delay, with no forced
  `Connection: close` on that response;
- the next request on that aged connection is answered completely with
  `Connection: close` and the peer sees EOF;
- a fresh short request on a young connection is served without close;
- writing `off` to the control file withdraws the limit: two requests on one
  connection succeed without close and the connection stays open;
- two pipelined short requests are both answered in order.

Evidence (`evidence/<timestamp>/<backend>/evidence.json`,
`app-events.jsonl`, server logs and `summary.json`) records client ports used
as connection ids, monotonic/wall timelines and every check result.

Run in the prepared Linux lab (the image ships `h11`; install `httptools` in
the interpreter used for the subprocess to exercise the second backend):

```sh
python3 .feedback/lab.py --seconds 240 -- \
  bash -lc 'cd /work && /opt/feedback-venv/bin/python \
    .feedback/connection_age_demo/run_demo.py --backends h11 \
    --python /opt/feedback-venv/bin/python'

# On a host/venv that has httptools installed:
.venv/bin/python .feedback/connection_age_demo/run_demo.py --backends both
```

Exit code `0` means every core check passed for every requested backend.
