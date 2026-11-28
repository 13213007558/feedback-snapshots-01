"""
test_tokens
~~~~~~~~~~~~~~~~

Refresh/Auth Token functionality tests

:copyright: (c) 2026-2026 by J. Christopher Wagner (jwag).
:license: MIT, see LICENSE for more details.
"""

import threading
from datetime import datetime, timedelta, timezone

import pytest
from flask import request
from freezegun import freeze_time
from itsdangerous import SignatureExpired
from sqlalchemy import Column, String

from flask_security import tokens as fs_tokens
from flask_security.datastore import PeeweeDatastore
from flask_security.tokens import RefreshTokenErrors, RefreshTokenForm
from flask_security.utils import parse_auth_token
from tests.conftest import db_isolation
from tests.test_csrf import _get_csrf_token
from tests.test_utils import (
    check_signals,
    json_authenticate,
    logout,
    FakeSerializer,
    verify_token,
)

pytestmark = pytest.mark.refresh_token()


def _set_refresh_tracker(app, refresh_token, **kwargs):
    with app.app_context():
        tdata = app.security.refresh_token_serializer.loads(refresh_token)
        refresh_tracker = app.security.datastore.find_refresh_tracker(tdata["family"])
        for k, v in kwargs.items():
            setattr(refresh_tracker, k, v)
        app.security.datastore.put(refresh_tracker)
        app.security.datastore.commit()
        if isinstance(app.security.datastore, PeeweeDatastore):
            app.security.datastore.db.close_db(None)


@pytest.mark.app_settings(testing_no_cookies=True)
@pytest.mark.settings(refresh_token_cookie_name=None)
def test_refresh(app, clients, get_message):
    """Test basic refresh token flow.
    - authenticate and receive auth_token and refresh_token
    - we hack the auth_token to be already expired
    - we should get a 401 when using it
    - use the /refresh-token endpoint to get a new refresh_token and auth_token
    - auth_token should be valid
    """
    start_ts = datetime.now(timezone.utc).replace(tzinfo=None).timestamp()
    max_age = app.config["SECURITY_REFRESH_TOKEN_MAX_AGE"]
    rts = app.security.remember_token_serializer
    app.security.remember_token_serializer = FakeSerializer(2.0)
    response = json_authenticate(clients)
    with pytest.raises(TypeError):
        clients.get_cookie("session")

    auth_token1 = response.json["response"]["user"]["authentication_token"]
    refresh_token = response.json["response"]["user"]["refresh_token"]

    tdict = app.security.refresh_token_serializer.loads(refresh_token)
    assert (
        tdict["expires_at"]
        > ((datetime.today() + max_age) - timedelta(days=1)).timestamp()
    )
    assert tdict["gen"] == 1
    assert tdict["last_used_at"] >= start_ts
    verify_token(clients, auth_token1, 401)

    # set auth_token serializer back to one that doesn't expire
    app.security.remember_token_serializer = rts
    response = clients.post("/refresh-token", json={"refresh_token": refresh_token})
    new_refresh_token = response.json["response"]["user"]["refresh_token"]
    auth_token = response.json["response"]["user"]["authentication_token"]
    verify_token(clients, auth_token)

    ntdict = app.security.refresh_token_serializer.loads(new_refresh_token)
    assert (
        ntdict["expires_at"]
        > ((datetime.today() + max_age) - timedelta(days=1)).timestamp()
    )
    assert ntdict["gen"] == 2
    assert tdict["family"] == ntdict["family"]


@pytest.mark.app_settings(testing_no_cookies=True)
@pytest.mark.settings(refresh_token_cookie_name=None)
def test_refresh_errors(app, client, get_message):
    response = json_authenticate(client)
    refresh_token = response.json["response"]["user"]["refresh_token"]
    response = client.post("/refresh-token", json={"refresh_token": ""})
    assert response.status_code == 400
    assert response.json["response"]["errors"][0] == "This field is required."

    response = client.post("/refresh-token", json={"refresh_token": "12345"})
    assert response.status_code == 400
    assert response.json["response"]["errors"][0].encode("utf-8") == get_message(
        "REFRESH_TOKEN_INVALID", reason=RefreshTokenErrors.INVALID.name
    )

    # This is a JSON endpoint only.
    response = client.post("/refresh-token", data={"refresh_token": refresh_token})
    assert response.status_code == 400

    # now delete the tracker from the server
    response = client.post("/refresh-token", json={"refresh_token": refresh_token})
    assert response.status_code == 200
    with app.test_request_context("/"):
        user = app.security.datastore.find_user(email="matt@lp.com")
        assert len(user.refresh_trackers) == 1
        app.security.datastore.delete(user.refresh_trackers[0])
        app.security.datastore.commit()
    response = client.post("/refresh-token", json={"refresh_token": refresh_token})
    assert response.status_code == 400
    assert response.json["response"]["errors"][0].encode("utf-8") == get_message(
        "REFRESH_TOKEN_INVALID", reason=RefreshTokenErrors.NOT_FOUND.name
    )


@pytest.mark.app_settings(testing_no_cookies=True)
@pytest.mark.settings(
    refresh_token_max_idle=timedelta(hours=1), refresh_token_cookie_name=None
)
def test_idle_expire(app, clients, get_message):
    response = json_authenticate(clients)
    refresh_token = response.json["response"]["user"]["refresh_token"]

    new_last_used_at = app.security.datetime_factory() - timedelta(days=1)
    _set_refresh_tracker(app, refresh_token, last_used_at=new_last_used_at)

    response = clients.post("/refresh-token", json={"refresh_token": refresh_token})
    assert response.status_code == 400
    assert response.json["response"]["errors"][0].encode("utf-8") == get_message(
        "REFRESH_TOKEN_INVALID", reason=RefreshTokenErrors.EXPIRED.name
    )


@pytest.mark.settings(refresh_token_cookie_name=None)
def test_gen_mismatch(app, clients, get_message, signals):
    # If there is generation mismatch, the system should revoke the
    # entire refresh token family.
    response = json_authenticate(clients)

    refresh_token1 = response.json["response"]["user"]["refresh_token"]

    response = clients.post("/refresh-token", json={"refresh_token": refresh_token1})
    refresh_token2 = response.json["response"]["user"]["refresh_token"]
    auth_token2 = response.json["response"]["user"]["authentication_token"]
    verify_token(clients, auth_token2)

    # now use refresh_token1 again and the system should revoke the entire
    # refresh token family and a signal sent
    response = clients.post("/refresh-token", json={"refresh_token": refresh_token1})
    assert response.status_code == 400
    rsignal = signals["refresh_tracker_revoked"][0]
    assert rsignal["request_endpoint"] == "security.refresh_token"
    assert rsignal["refresh_errors"] == RefreshTokenErrors.GEN_MISMATCH

    # now use the supposedly good refresh_token - it too should have been revoked
    response = clients.post("/refresh-token", json={"refresh_token": refresh_token2})
    assert response.status_code == 400
    assert response.json["response"]["errors"][0].encode("utf-8") == get_message(
        "REFRESH_TOKEN_INVALID", reason=RefreshTokenErrors.REVOKED.name
    )
    check_signals(signals, ["refresh_tracker_revoked", "refresh_tracker_created"])


@pytest.mark.app_settings(testing_no_cookies=True)
@pytest.mark.settings(refresh_token_cookie_name=None)
def test_auto_cleanup_expired(app, clients, get_message, signals):
    # test that expired refresh trackers are cleaned up as part of getting a new tracker
    response = json_authenticate(clients)
    refresh_token = response.json["response"]["user"]["refresh_token"]
    new_expires_at = app.security.datetime_factory() - timedelta(days=1)
    _set_refresh_tracker(app, refresh_token, expires_at=new_expires_at)

    response = clients.post("/refresh-token", json={"refresh_token": refresh_token})
    assert response.status_code == 400
    assert response.json["response"]["errors"][0].encode("utf-8") == get_message(
        "REFRESH_TOKEN_INVALID", reason=RefreshTokenErrors.EXPIRED.name
    )

    # log out and back in and should get a new refresh token
    logout(clients)
    response = json_authenticate(clients)
    check_signals(signals, {"refresh_tracker_created": 2})

    with app.app_context():
        user = app.security.datastore.find_user(email="matt@lp.com")
        assert len(user.refresh_trackers) == 1


@pytest.mark.app_settings(testing_no_cookies=True)
@pytest.mark.settings(refresh_token_cookie_name=None)
def test_reset(app, clients, get_message):
    response = json_authenticate(clients)
    refresh_token = response.json["response"]["user"]["refresh_token"]

    with app.test_request_context("/"):
        user = app.security.datastore.find_user(email="matt@lp.com")
        assert len(user.refresh_trackers) == 1
        app.security.datastore.refresh_tracker_reset(user)
        app.security.datastore.commit()

    response = clients.post("/refresh-token", json={"refresh_token": refresh_token})
    assert response.status_code == 400
    assert response.json["response"]["errors"][0].encode("utf-8") == get_message(
        "REFRESH_TOKEN_INVALID", reason=RefreshTokenErrors.REVOKED.name
    )


class UserWithTokenUniquifier:
    fs_token_uniquifier = Column(String(64), unique=True, nullable=False)


@pytest.mark.app_settings(
    TESTING_USER_MIXIN=UserWithTokenUniquifier, testing_no_cookies=True
)
@pytest.mark.settings(refresh_token_cookie_name=None)
@pytest.mark.changeable()
def test_token_uniquifier(app, client, get_message):
    # Test if User model has a fs_token_uniquifier field then change password doesn't
    # affect refresh tokens.
    with app.test_request_context("/"):
        user = app.security.datastore.find_user(email="matt@lp.com")
        assert user.fs_token_uniquifier is not None

    response = json_authenticate(client)
    refresh_token = response.json["response"]["user"]["refresh_token"]
    auth_token = response.json["response"]["user"]["authentication_token"]
    headers = {"Authentication-Token": auth_token}

    response = client.post(
        "/change",
        json=dict(
            password="password",
            new_password="awesome sunset",
            new_password_confirm="awesome sunset",
        ),
        headers=headers,
    )
    assert response.status_code == 200

    response = client.post("/refresh-token", json={"refresh_token": refresh_token})
    assert response.status_code == 200


@pytest.mark.app_settings(testing_no_cookies=True)
@pytest.mark.changeable()
@pytest.mark.settings(refresh_token_cookie_name=None)
def test_no_token_uniquifier(app, client, get_message):
    # Test if User model doesn't have a fs_token_uniquifier field then change
    # password will invalidate all refresh tokens.
    response = json_authenticate(client)
    refresh_token = response.json["response"]["user"]["refresh_token"]
    auth_token = response.json["response"]["user"]["authentication_token"]
    headers = {"Authentication-Token": auth_token}

    response = client.post(
        "/change",
        json=dict(
            password="password",
            new_password="awesome sunset",
            new_password_confirm="awesome sunset",
        ),
        headers=headers,
    )
    assert response.status_code == 200

    response = client.post("/refresh-token", json={"refresh_token": refresh_token})
    assert response.status_code == 400


@pytest.mark.app_settings(testing_no_cookies=True)
@pytest.mark.settings(refresh_token_cookie_name=None)
def test_logout_with_token(app, client, get_message):
    response = json_authenticate(client)
    refresh_token = response.json["response"]["user"]["refresh_token"]
    auth_token = response.json["response"]["user"]["authentication_token"]
    headers = {"Authentication-Token": auth_token}
    client.post("/logout", json=dict(refresh_token=refresh_token), headers=headers)

    response = client.post("/refresh-token", json={"refresh_token": refresh_token})
    assert response.status_code == 400
    assert response.json["response"]["errors"][0].encode("utf-8") == get_message(
        "REFRESH_TOKEN_INVALID", reason=RefreshTokenErrors.REVOKED.name
    )
    with app.test_request_context("/"):
        user = app.security.datastore.find_user(email="matt@lp.com")
        assert len(user.refresh_trackers) == 1
        assert user.refresh_trackers[0].revoked_at is not None


@pytest.mark.settings(
    refresh_token_cookie_name="fs_rtoken_test",
    refresh_token_cookie=dict(
        samesite="Lax",
        httponly=True,
        secure=True,
    ),
)
def test_refresh_cookie(app, client, get_message):
    """If we configure a cookie we shouldn't get the refresh token in the response.
    The cookie should be properly updated when getting a new auth_token.
    The cookie should be deleted as part of logout.
    """
    response = json_authenticate(client)
    assert "refresh_token" not in response.json["response"]["user"]
    rcookie = client.get_cookie("fs_rtoken_test")
    assert rcookie is not None
    assert rcookie.http_only
    assert rcookie.same_site == "Lax"
    assert rcookie.secure
    tdict = app.security.refresh_token_serializer.loads(rcookie.value)
    assert tdict["gen"] == 1

    auth_token = response.json["response"]["user"]["authentication_token"]
    verify_token(client, auth_token)

    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    response = client.post("/refresh-token", headers=headers)
    assert response.status_code == 200

    nrcookie = client.get_cookie("fs_rtoken_test")
    assert nrcookie is not None
    assert nrcookie.http_only
    ntdict = app.security.refresh_token_serializer.loads(nrcookie.value)
    assert ntdict["gen"] == 2
    assert tdict["family"] == ntdict["family"]

    # log out and ensure cookie is removed
    client.post("/logout")
    assert client.get_cookie("fs_rtoken_test") is None
    assert len(client._cookies) == 1  # session
    with app.test_request_context("/"):
        user = app.security.datastore.find_user(email="matt@lp.com")
        assert len(user.refresh_trackers) == 1
        assert user.refresh_trackers[0].revoked_at is not None


@pytest.mark.csrf(csrfprotect=True)
def test_refresh_token_csrf(app, client, get_message):
    csrf_token = _get_csrf_token(client)
    headers = {"X-CSRF-Token": csrf_token}

    json_authenticate(client, headers=headers)
    rcookie = client.get_cookie("fs_refresh")
    assert rcookie is not None

    response = client.post("/refresh-token", json={})
    assert response.status_code == 400
    assert response.json["response"]["errors"][0] == "The CSRF token is missing."

    client.post("/refresh-token", json={}, headers=headers)
    nrcookie = client.get_cookie("fs_refresh")
    assert nrcookie is not None
    ntdict = app.security.refresh_token_serializer.loads(nrcookie.value)
    assert ntdict["gen"] == 2

    # upon logout refresh tracker/token should have been revoked
    client.post("/logout")
    assert client.get_cookie("fs_rtoken_test") is None
    with app.test_request_context("/"):
        user = app.security.datastore.find_user(email="matt@lp.com")
        assert len(user.refresh_trackers) == 1
        assert user.refresh_trackers[0].revoked_at is not None


@pytest.mark.settings(token_max_age=60)
def test_auth_token_max_age_int(app, client_nc):
    with app.app_context():
        with freeze_time(datetime.now(timezone.utc) + timedelta(minutes=-3)):
            response = json_authenticate(client_nc)
            token = response.json["response"]["user"]["authentication_token"]
        with pytest.raises(SignatureExpired):
            parse_auth_token(token)


@pytest.mark.settings(token_max_age=timedelta(days=3))
def test_auth_token_max_age_delta(app, client_nc):
    with app.app_context():
        with freeze_time(datetime.now(timezone.utc) + timedelta(days=-5)):
            response = json_authenticate(client_nc)
            token = response.json["response"]["user"]["authentication_token"]
        with pytest.raises(SignatureExpired):
            parse_auth_token(token)


@pytest.mark.settings(token_max_age=0)
def test_auth_token_max_age_0(app, client_nc):
    with app.app_context():
        with freeze_time(datetime.now(timezone.utc) + timedelta(weeks=-1000)):
            response = json_authenticate(client_nc)
            token = response.json["response"]["user"]["authentication_token"]
        with pytest.raises(SignatureExpired):
            parse_auth_token(token)


@pytest.mark.settings(token_max_age=timedelta(days=6))
def test_per_user_expired_token(app, client_nc):
    # Test expiry in auth_token using callable
    with app.app_context():
        with freeze_time(datetime.now(timezone.utc) + timedelta(days=-3)):

            def exp(user):
                assert user.email == "matt@lp.com"
                return int((datetime.now(timezone.utc) + timedelta(days=1)).timestamp())

            app.config["SECURITY_TOKEN_EXPIRE_TIMESTAMP"] = exp

            response = json_authenticate(client_nc)
            token = response.json["response"]["user"]["authentication_token"]
        with pytest.raises(SignatureExpired) as e:
            parse_auth_token(token)
        assert "token[exp] value expired" in e.value.message


def test_per_user_not_expired_token(app, client_nc):
    # Test expiry in auth_token using callable
    def exp(user):
        assert user.email == "matt@lp.com"
        return int((datetime.now(timezone.utc) + timedelta(days=1)).timestamp())

    app.config["SECURITY_TOKEN_EXPIRE_TIMESTAMP"] = exp

    response = json_authenticate(client_nc)
    token = response.json["response"]["user"]["authentication_token"]
    verify_token(client_nc, token)


class MyRefreshForm(RefreshTokenForm):
    test_barrier = threading.Barrier(2)

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

    def validate(self, **kwargs):
        res = super().validate(**kwargs)
        MyRefreshForm.test_barrier.wait(5)
        return res


@pytest.mark.parametrize("app", db_isolation, indirect=True)
@pytest.mark.app_settings(
    testing_no_cookies=True,
    sqlite_use_tempfile=True,
)
@pytest.mark.settings(refresh_token_cookie_name=None, refresh_token_form=MyRefreshForm)
def test_racing_refresh(app, clients):
    """
    Test the atomic increment for generation #.
    This is done using an atomic update at the datastore level.
    """
    from concurrent.futures import ThreadPoolExecutor

    def post(path, payload, token=None):
        headers = {"Authentication-Token": token} if token else {}
        with app.test_client() as client:
            return client.post(path, json=payload, headers=headers)

    def login(email):
        response = post(
            "/login?include_auth_token",
            {"email": email, "password": "password"},
        )
        assert response.status_code == 200, (
            "login",
            email,
            response.status_code,
            response.get_json(),
        )
        user = response.get_json()["response"]["user"]
        assert user.get("authentication_token") and user.get("refresh_token")
        return user

    def refresh(token, auth_token=None):
        return post("/refresh-token", {"refresh_token": token}, auth_token)

    matt = login("matt@lp.com")
    with app.test_request_context("/"):
        user = app.security.datastore.find_user(email="matt@lp.com")
        assert len(user.refresh_trackers) == 1
        assert user.refresh_trackers[0].gen == 1
        assert user.refresh_trackers[0].revoked_at is None

    def race_request():
        response = refresh(matt["refresh_token"])
        return response.status_code, response.get_json()

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(race_request) for _ in range(2)]
        raced = [future.result(timeout=25) for future in futures]

    statuses = [status for status, _ in raced]
    """    if not all(st in statuses for st in (200, 400)):
        print(statuses)
        print(raced)"""
    assert all(st in statuses for st in (200, 400))

    with app.test_request_context("/"):
        user = app.security.datastore.find_user(email="matt@lp.com")
        assert len(user.refresh_trackers) == 1
        assert user.refresh_trackers[0].gen == 2
        assert user.refresh_trackers[0].revoked_at is not None


class _BarrierRefreshForm(RefreshTokenForm):
    # Both requests block here after validation is complete and only proceed
    # once they have both reached the barrier - so they are "prepared" before
    # either performs the atomic generation exchange.
    barrier = threading.Barrier(2)

    def validate(self, **kwargs):
        result = super().validate(**kwargs)
        _BarrierRefreshForm.barrier.wait(5)
        return result


def _single_tracker(app):
    with app.test_request_context("/"):
        user = app.security.datastore.find_user(email="matt@lp.com")
        active = [rt for rt in user.refresh_trackers if rt.revoked_at is None]
        assert len(active) == 1
        tracker = active[0]
        return tracker.refresh_family, tracker.gen, tracker.revoked_at


def _all_trackers(app):
    with app.test_request_context("/"):
        user = app.security.datastore.find_user(email="matt@lp.com")
        return [
            (rt.refresh_family, rt.gen, rt.revoked_at) for rt in user.refresh_trackers
        ]


def _fail_cookie_on_refresh(monkeypatch):
    # Make the browser's post-action (setting the new refresh token cookie)
    # fail, but only on the refresh endpoint so login still succeeds.
    real_set_cookie = fs_tokens.set_refresh_token_cookie

    def flaky_set_cookie(response, token):
        if request.path == "/refresh-token":
            raise RuntimeError("simulated cookie post-action failure")
        return real_set_cookie(response, token=token)

    monkeypatch.setattr(fs_tokens, "set_refresh_token_cookie", flaky_set_cookie)


@pytest.mark.app_settings(testing_no_cookies=True)
@pytest.mark.settings(refresh_token_cookie_name=None)
def test_refresh_json_tracking_matches_body_delivery(app, clients):
    """A script/JSON client receives the new refresh token in the response body.

    There is no browser cookie post-action, so a normal refresh simply rotates
    the single tracker in place: the family is unchanged, the generation bumps
    and the tracker is NOT revoked - independent of the cookie code path.
    """
    response = json_authenticate(clients)
    refresh_token = response.json["response"]["user"]["refresh_token"]
    family, gen, revoked_at = _single_tracker(app)
    assert gen == 1 and revoked_at is None

    response = clients.post("/refresh-token", json={"refresh_token": refresh_token})
    assert response.status_code == 200
    new_refresh_token = response.json["response"]["user"]["refresh_token"]
    assert new_refresh_token != refresh_token

    new_family, new_gen, new_revoked = _single_tracker(app)
    assert new_family == family
    assert new_gen == gen + 1
    assert new_revoked is None


def test_refresh_cookie_failure_revokes_family(app, client, monkeypatch, signals):
    """If the cookie post-action fails the rotated family must be revoked.

    The browser never receives the new refresh token while still holding the
    old one. Both authorizations must not remain usable at once - on failure
    the family is revoked (fail closed) and the client recovers by logging in
    again, which mints a brand new family.
    """
    _fail_cookie_on_refresh(monkeypatch)

    response = json_authenticate(client)
    assert response.status_code == 200
    assert client.get_cookie("fs_refresh") is not None
    family, gen, revoked_at = _single_tracker(app)
    assert gen == 1 and revoked_at is None

    # In production this surfaces as a 500; the test client re-raises.
    with pytest.raises(RuntimeError):
        client.post(
            "/refresh-token",
            headers={"Accept": "application/json", "Content-Type": "application/json"},
        )

    # Neither the old nor the (undelivered) new authorization remains usable.
    assert len(_all_trackers(app)) == 1
    failed_family, failed_gen, failed_revoked = _all_trackers(app)[0]
    assert failed_family == family
    assert failed_gen == 2
    assert failed_revoked is not None

    revoked_signal = signals["refresh_tracker_revoked"][-1]
    assert revoked_signal["request_endpoint"] == "security.refresh_token"
    assert revoked_signal["refresh_errors"] == RefreshTokenErrors.REVOKED

    # The legitimate client's next move: the old cookie is rejected ...
    response = client.post(
        "/refresh-token",
        headers={"Accept": "application/json", "Content-Type": "application/json"},
    )
    assert response.status_code == 400

    # ... and a fresh authentication recovers access via a new, usable family.
    with app.test_client() as recovery_client:
        response = json_authenticate(recovery_client)
        assert response.status_code == 200
        assert recovery_client.get_cookie("fs_refresh") is not None

    recovered_family, recovered_gen, recovered_revoked = _single_tracker(app)
    assert recovered_family != family
    assert recovered_gen == 1 and recovered_revoked is None


@pytest.mark.parametrize("app", db_isolation, indirect=True)
@pytest.mark.app_settings(sqlite_use_tempfile=True)
@pytest.mark.settings(refresh_token_form=_BarrierRefreshForm)
def test_concurrent_cookie_refresh_failure_fail_closed(app, client, monkeypatch):
    """Two cookie refreshes are prepared together, then finish one after another.

    The winner performs the generation bump but its cookie post-action fails;
    the loser already loses the atomic race (GEN_MISMATCH). Regardless of
    ordering the single family ends rotated and revoked so the old and new
    authorizations are never simultaneously valid.
    """
    real_set_cookie = fs_tokens.set_refresh_token_cookie
    fail_lock = threading.Lock()
    state = {"refresh_calls": 0}

    def flaky_set_cookie(response, token):
        if request.path == "/refresh-token":
            with fail_lock:
                state["refresh_calls"] += 1
                if state["refresh_calls"] == 1:  # the winner's post-action fails
                    raise RuntimeError("simulated cookie post-action failure")
        return real_set_cookie(response, token=token)

    monkeypatch.setattr(fs_tokens, "set_refresh_token_cookie", flaky_set_cookie)

    response = json_authenticate(client)
    assert response.status_code == 200
    family, _, _ = _single_tracker(app)
    cookie_value = client.get_cookie("fs_refresh").value

    outcomes = []

    def refresh_request():
        with app.test_client() as race_client:
            race_client.set_cookie("fs_refresh", cookie_value)
            try:
                result = race_client.post(
                    "/refresh-token",
                    headers={
                        "Accept": "application/json",
                        "Content-Type": "application/json",
                    },
                )
                outcomes.append(("response", result.status_code))
            except RuntimeError:
                outcomes.append(("raised", None))

    threads = [threading.Thread(target=refresh_request) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    kinds = {kind for kind, _ in outcomes}
    # one request lost the race (400), the winner's post-action raised
    assert ("response", 400) in outcomes
    assert "raised" in kinds

    assert len(_all_trackers(app)) == 1
    final_family, final_gen, final_revoked = _all_trackers(app)[0]
    assert final_family == family
    assert final_gen == 2
    assert final_revoked is not None
