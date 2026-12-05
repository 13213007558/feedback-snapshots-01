# pyu2f

Support for pyu2f library is discontinued, because U2F is an outdated FIDO spec.
In favor of embracing FIDO2 and more secure protocols, [Yubico/python-fido2](https://github.com/Yubico/python-fido2)
is recommended, which also has backward compatible support for U2F.

[![Build Status](https://travis-ci.org/google/pyu2f.svg?branch=master)](https://travis-ci.org/google/pyu2f)

pyu2f is a python based U2F host library for Linux, Windows, and MacOS. It
provides functionality for interacting with a U2F device over USB.

## Features

pyu2f uses ctypes to make system calls directly to interface with the USB HID
device. This means that no platform specific shared libraries need to be
compiled for pyu2f to work.

By default pyu2f will use its own U2F stack implementation to sign requests. If
desired, pyu2f can offload signing to a pluggable command line tool. Offloading
is not yet supported for U2F registration.

## Usage

The recommended approach for U2F signing (authentication) is through the
convenience interface:

```
from pyu2f import model
from pyu2f.convenience import authenticator

...

registered_key = model.RegisteredKey(b64_encoded_key)
challenge_data = [{'key': registered_key, 'challenge': raw_challenge_data}]

api = authenticator.CreateCompositeAuthenticator(origin)
response = api.Authenticate(app_id, challenge_data)

```

See baseauthenticator.py for interface details.

## Authentication Plugin

The convenience interface allows for a pluggable authenticator to be defined and
used instead of the built in U2F stack.

This can be done by setting the SK_SIGNING_PLUGIN environment variable to the
plugin tool. The plugin tool should follow the specification detailed in
customauthenticator.py

If SK_SIGNING_PLUGIN is set, the convenience layer will invoke the signing
plugin whenver Authenticate() is called.

## Cancelling and restarting a confirmation

A login can be cancelled while the current security-key confirmation is still
waiting for a touch, after which the user restarts on another registered
device.  The classic synchronous `Authenticate(app_id, challenge_data)` call
is unchanged and remains the recommended one-shot API.  For overlapping
confirmations, `LocalAuthenticator` additionally returns an optional
`ConfirmationHandle` from `StartConfirmation(...)`:

```python
from pyu2f.convenience.localauthenticator import LocalAuthenticator

auth = LocalAuthenticator(origin)

# First confirmation on device 1; runs on its own worker thread and owns
# its device read/write session and cleanup.
first = auth.StartConfirmation(app_id, challenge_data)

# The user cancels before device 1's read returns.  The flag is visible
# immediately; a late success from device 1 is rejected by the coordinator
# and never reaches the application.
first.cancel(reason='user_restarted_on_another_key')

# New, current confirmation on device 2.
current = auth.StartConfirmation(app_id, challenge_data_on_device_2)
result = current.wait(timeout=30)  # only the current attempt's material
```

Each handle is bound to one attempt.  A `ConfirmationCoordinator` keeps the
single current handle; `ConfirmationHandle.cancel()` detaches the current
pointer only when the cancelled handle is still current, so an old device's
late result, read error or close failure only updates that attempt's own
`DeviceExitRecord` and cannot revoke the new confirmation.  Every attempt
closes its transport through the duck-typed `close`/`Close` hook (best
effort; close errors are recorded on the attempt's exit record).

The entry point `CreateCompositeAuthenticator(origin)` also exposes
`StartConfirmation(...)`, delegating to the first available authenticator
that supports handles.

### Local replay with transport doubles

`pyu2f/tests/confirmation_test.py` drives the real U2F/APDU stack with
in-memory transport doubles for two fictional registered devices: device D1
is blocked in its read until after cancellation and returns its success late;
device D2 finishes normally in the new confirmation; a final ordinary
`Authenticate(...)` call covers the unchanged single-call path.  It records
the material actually handed to the application, per-device close
observations and per-request exit records.

Run the acceptance replay (writes `artifacts/cancellation-replay.json` and
exits non-zero if any ownership/cleanup assertion fails):

```
.venv/bin/python replay_cancellation.py
```

Run the regression tests (stdlib `unittest`, no extra dependencies):

```
.venv/bin/python -m unittest pyu2f.tests.confirmation_test -v
```
