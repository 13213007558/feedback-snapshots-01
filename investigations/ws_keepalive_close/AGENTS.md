# Investigation scope

This directory contains a read-only forensic replay of two simulated WebSocket
connections. It does not ship production code and is excluded from the library
test suite.

- Inputs are synthetic frames only: Ping, Pong, Close, and TCP EOF.
- No application payload is recorded; the generator hashes every data frame.
- Replays must be deterministic. Do not use wall-clock sleeps or real sockets.
- Run with `python -m investigations.ws_keepalive_close.replay` from the
  repository root, or `python -m unittest investigations.ws_keepalive_close`.
