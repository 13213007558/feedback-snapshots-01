# conn-b: Close was confirmed in both directions, then the pending keepalive timed out during CLOSING

- Last confirmed heartbeat: `{'id': 'hb-01', 'at': 20.051, 'kind': 'pong_received'}`
- Last Ping sent: `{'id': 'hb-02', 'at': 40.048}`
- Close direction: `{'remote_close_seen_by_protocol': True, 'remote_close': {'code': 1000, 'reason': 'bye'}, 'local_close_sent': {'code': 1000, 'reason': 'bye', 'triggered_by': 'echo'}, 'order': 'remote_then_local'}`
- Remote close field: `observed` (`close_frame_processed_before_teardown`)
- Remote close proven absent: `False`
- TCP: `{'remote_eof_observed': False, 'local_eof_sent': True, 'local_abort': True, 'send_context_drains_after_close': 4}`
- Final state: `CLOSED`
- Close code reported: `1000`
- Close exception: `received 1000 (OK) bye; then sent 1000 (OK) bye`

| t (s) | event | evidence |
|---:|---|---|
| 20.043 | `ping_sent` | {'id': 'hb-01'} |
| 20.051 | `pong_received` | {'id': 'hb-01'} |
| 40.048 | `ping_sent` | {'id': 'hb-02'} |
| 41.090 | `browser_claims_close_sent` | {'code': 1000, 'reason': 'bye', 'source': 'browser'} |
| 41.104 | `close_frame_processed` | {'code': 1000, 'reason': 'bye', 'order': 'remote_then_local'} |
| 41.104 | `close_frame_sent` | {'code': 1000, 'reason': 'bye', 'triggered_by': 'echo'} |
| 41.105 | `tcp_eof_sent` | {} |
| 60.074 | `keepalive_timeout` | {'level': 'DEBUG'} |
| 60.080 | `transport_abort` | {} |
| 60.082 | `connection_lost` | {'exc': None} |
