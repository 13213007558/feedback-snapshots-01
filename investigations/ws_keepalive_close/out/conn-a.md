# conn-a: Browser CLOSE arrived after the server had already failed the connection

- Last confirmed heartbeat: `{'id': 'hb-01', 'at': 20.12, 'kind': 'pong_received'}`
- Last Ping sent: `{'id': 'hb-02', 'at': 40.04}`
- Close direction: `{'remote_close_seen_by_protocol': False, 'remote_close': None, 'local_close_sent': {'code': 1011, 'reason': 'keepalive ping timeout', 'triggered_by': 'local'}, 'order': None}`
- Remote close field: `undetermined` (`inbound_close_arrived_after_local_fail_discarded`)
- Remote close proven absent: `False`
- TCP: `{'remote_eof_observed': True, 'local_eof_sent': True, 'local_abort': False, 'send_context_drains_after_close': 6}`
- Final state: `CLOSED`
- Close code reported: `1006`
- Close exception: `sent 1011 (internal error) keepalive ping timeout; no close frame received`

| t (s) | event | evidence |
|---:|---|---|
| 20.036 | `ping_sent` | {'id': 'hb-01'} |
| 20.120 | `pong_received` | {'id': 'hb-01'} |
| 40.040 | `ping_sent` | {'id': 'hb-02'} |
| 60.161 | `browser_claims_close_sent` | {'code': 1000, 'reason': 'bye', 'source': 'browser'} |
| 60.168 | `keepalive_timeout` | {'level': 'DEBUG'} |
| 60.176 | `fail_called` | {'code': 1011, 'reason': 'keepalive ping timeout'} |
| 60.191 | `close_frame_sent` | {'code': 1011, 'reason': 'keepalive ping timeout', 'triggered_by': 'fail()'} |
| 60.193 | `tcp_eof_sent` | {} |
| 60.285 | `inbound_close_ignored_after_fail` | {'note': 'fail() replaced the parser with discard() (RFC 6455 7.1.7)'} |
| 60.285 | `tcp_eof_received` | {} |
| 60.288 | `connection_lost` | {'exc': None} |
