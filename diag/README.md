# WEBrick 403 / write-failure diagnostic

Self-contained, read-only probe. It sends **bare GET requests only — no request
bodies are sent or printed**.

## Run

```sh
ruby diag/diag_403.rb
```

On a normal host it binds a real TCP listener on `127.0.0.1:0`. If `bind(2)` is
forbidden (a sandbox), it transparently switches to an in-process `Socket.pair`
and drives the unchanged `WEBrick::HTTPServer#run` method, so the routing,
servlet, response-write and access-log code paths are identical. The reported
transport line tells you which mode was used.

## Routes under test

| Route            | Origin of the response                      | Business code ran? |
|------------------|---------------------------------------------|--------------------|
| `/ok`            | mounted proc sets 200 (control)             | yes                |
| `/deny`          | mounted proc sets `res.status = 403`        | yes — application 403 |
| `/files/subdir/` | `FileHandler#set_dir_list` raises Forbidden | no — framework 403 |
| `/stream-fail`   | proc sets 200, body stream then raises locally | yes, but write fails |

## How to read the result

- The two 403 rows are byte-for-byte indistinguishable in the access log's
  status field (`%s`). Separate them with the **business audit** (only `/deny`
  has an entry) and the **server error log** (only the framework 403 is logged
  as `ERROR no access permission ...`).
- `/stream-fail` shows `200 0` in the access log but the client receives
  headers with `Content-Length: 100` and **0 body bytes**. The access-log
  status is therefore only the *attempted* status; proof of the real failure
  lives in the server error log (`IOError: simulated local write failure`).

Artifacts (access log, business audit, server log) are written under a fresh
`$TMPDIR` directory whose paths are printed at the end of the run.
