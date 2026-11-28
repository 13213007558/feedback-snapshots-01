# conn-c: TCP vanished while a keepalive ping was outstanding

- Last confirmed heartbeat: `{'id': 'hb-01', 'at': 20.127, 'kind': 'pong_received'}`
- Last Ping sent: `{'id': 'hb-02', 'at': 40.038}`
- Close direction: `{'remote_close_seen_by_protocol': False, 'remote_close': None, 'local_close_sent': None, 'order': None}`
- Remote close field: `not_observed` (`tcp_eof_without_close_frame`)
- Remote close proven absent: `False`
- TCP: `{'remote_eof_observed': True, 'local_eof_sent': True, 'local_abort': False, 'send_context_drains_after_close': 4}`
- Final state: `CLOSED`
- Close code reported: `1006`
- Close exception: `no close frame received or sent`

| t (s) | event | evidence |
|---:|---|---|
| 20.032 | `ping_sent` | {'id': 'hb-01'} |
| 20.127 | `pong_received` | {'id': 'hb-01'} |
| 40.038 | `ping_sent` | {'id': 'hb-02'} |
| 40.088 | `tcp_eof_received` | {} |
| 40.090 | `fail_called` | {'code': 1006, 'reason': 'unexpected end of stream'} |
| 40.093 | `tcp_eof_sent` | {} |
| 40.093 | `connection_lost` | {'exc': None} |
