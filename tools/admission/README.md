# Peak admission exercise artifacts

This directory contains the reference scenario and the strict end-to-end
check for the reversible runtime admission change implemented in
`lib/puma/admission.rb` (see [`docs/admission.md`](../../docs/admission.md)).

* `peak_scenario.rb` — Rack scenario: `/health` (fast lane), `/slow?ms=`,
  `POST /tickets` (acceptance id + in-process terminal work),
  `GET /tickets/:id`, `GET /scene`.
* `peak_policy_check.rb` — boots the real `bin/puma`, applies and reverts the
  capacity through the control server and `pumactl`, samples the combined
  `/admission` record to JSONL, and asserts the acceptance/P99/thread-cap
  contract. Exits `0` only when every check passes.

Run inside the Linux lab (the prepared fixture allows loopback binding):

```sh
python3 .feedback/lab.py --seconds 200 -- ruby tools/admission/peak_policy_check.rb
```

Fast iteration with shorter windows:

```sh
python3 .feedback/lab.py --seconds 120 -- env \
  PEAK_BASELINE_SECONDS=4 PEAK_GATED_SECONDS=8 PEAK_REVERT_SECONDS=4 \
  ruby tools/admission/peak_policy_check.rb
```

On a host where local binding is permitted:

```sh
bash .feedback/ruby-env.sh tools/admission/peak_policy_check.rb
```

Evidence (`peak-report.json`, `records.jsonl`, `puma.log`) is written under
`PEAK_EVIDENCE_DIR` or a temporary directory; the final `--- REPORT ...` line
and `PEAK_POLICY_CHECK=PASS` are printed to stdout.
