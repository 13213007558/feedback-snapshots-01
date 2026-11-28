"""
test_recovery_codes
~~~~~~~~~~~~~~~~~

recovery code tests

:copyright: (c) 2022-2024 by J. Christopher Wagner (jwag).
:license: MIT, see LICENSE for more details.
"""

import re
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from flask_security import MfRecoveryForm, SQLAlchemyUserDatastore

from tests.test_two_factor import tf_authenticate
from tests.test_utils import (
    authenticate,
    logout,
    reset_fresh,
    setup_tf_sms,
)

pytestmark = pytest.mark.two_factor()


@pytest.mark.settings(multi_factor_recovery_codes=True)
def test_rc_json(app, clients, get_message):
    # Test recovery codes
    # gal has two-factor already setup for 'sms'
    client = clients
    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    tf_authenticate(app, client)

    response = client.get("/mf-recovery-codes", headers=headers)
    assert response.status_code == 200
    codes = response.json["response"]["recovery_codes"]
    assert len(codes) == 0

    response = client.post("/mf-recovery-codes", headers=headers)
    codes = response.json["response"]["recovery_codes"]
    assert len(codes) == 5

    response = client.get("/mf-recovery-codes", headers=headers)
    recodes = response.json["response"]["recovery_codes"]
    assert len(recodes) == 5 and codes[0] == recodes[0]

    response = client.get("/mf-recovery-codes", headers=headers)
    assert response.status_code == 200
    assert not hasattr(response.json["response"], "recovery_codes")

    # endpoint is for unauthenticated only
    response = client.post("/mf-recovery", json=dict(code=codes[0]))
    assert response.status_code == 400
    logout(client)

    response = client.post("/login", json=dict(email="gal@lp.com", password="password"))
    assert response.json["response"]["tf_required"]

    response = client.post("/mf-recovery", json=dict(code=codes[0]))
    assert response.status_code == 200

    # verify actually logged in
    response = client.get("/profile", follow_redirects=False)
    assert response.status_code == 200

    # logout and try again - first code shouldn't work again
    logout(client)
    response = client.post("/login", json=dict(email="gal@lp.com", password="password"))
    assert response.json["response"]["tf_required"]

    response = client.post("/mf-recovery", json=dict(code=codes[0]))
    assert response.status_code == 400
    assert response.json["response"]["errors"][0].encode("utf-8") == get_message(
        "INVALID_RECOVERY_CODE"
    )
    response = client.post("/mf-recovery", json=dict(code=codes[1]))
    assert response.status_code == 200


@pytest.mark.settings(multi_factor_recovery_codes=True)
def test_rc(app, client, get_message):
    # Test recovery codes
    # gal has two-factor already setup for 'sms'
    tf_authenticate(app, client)

    response = client.get("/mf-recovery-codes?show_codes=hi")
    assert response.status_code == 200
    assert get_message("NO_RECOVERY_CODES_SETUP") in response.data

    response = client.post("/mf-recovery-codes")
    rd = response.data.decode("utf-8")
    codes = re.findall(r"[a-f,\d]{4}-[a-f,\d]{4}-[a-f,\d]{4}", rd)
    assert len(codes) == 5

    response = client.get("/mf-recovery-codes?show_codes=hi")
    assert response.status_code == 200
    assert b"Recovery Codes" in response.data
    rd = response.data.decode("utf-8")
    codes = re.findall(r"[a-f,\d]{4}-[a-f,\d]{4}-[a-f,\d]{4}", rd)
    assert len(codes) == 5

    # endpoint is for unauthenticated only
    response = client.post(
        "/mf-recovery", data=dict(code=codes[0]), follow_redirects=False
    )
    assert response.status_code in [302, 303]
    logout(client)

    response = client.post("/login", json=dict(email="gal@lp.com", password="password"))
    assert response.json["response"]["tf_required"]

    response = client.post(
        "/mf-recovery", data=dict(code=codes[0]), follow_redirects=True
    )
    assert response.status_code == 200

    # verify actually logged in
    response = client.get("/profile", follow_redirects=False)
    assert response.status_code == 200

    # logout and try again - first code shouldn't work again
    logout(client)
    response = client.post("/login", data=dict(email="gal@lp.com", password="password"))

    response = client.post("/mf-recovery", data=dict(code=codes[0]))
    assert get_message("INVALID_RECOVERY_CODE") in response.data
    response = client.post(
        "/mf-recovery", data=dict(code=codes[1]), follow_redirects=True
    )
    assert response.status_code == 200
    # verify actually logged in
    response = client.get("/profile", follow_redirects=False)
    assert response.status_code == 200


@pytest.mark.settings(multi_factor_recovery_codes=True)
def test_rc_reset(app, client, get_message):
    # test that reset_user_access, removes recovery codes
    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    tf_authenticate(app, client)

    response = client.post("/mf-recovery-codes", headers=headers)
    codes = response.json["response"]["recovery_codes"]
    assert len(codes) == 5

    with app.app_context():
        user = app.security.datastore.find_user(email="gal@lp.com")
        app.security.datastore.reset_user_access(user)
        app.security.datastore.commit()

    client.post("/login", json=dict(email="gal@lp.com", password="password"))
    response = client.get("/mf-recovery-codes", headers=headers)
    codes = response.json["response"]["recovery_codes"]
    assert len(codes) == 0


@pytest.mark.settings(multi_factor_recovery_codes=True, url_prefix="/api")
def test_rc_bad_state(app, client, get_message):
    response = client.post("/api/mf-recovery", json=dict(code="hi"))
    assert response.status_code == 400
    assert response.json["response"]["errors"][0].encode("utf-8") == get_message(
        "TWO_FACTOR_PERMISSION_DENIED"
    )

    response = client.post(
        "/api/mf-recovery", data=dict(code="hi"), follow_redirects=False
    )
    assert response.status_code in [302, 303]
    assert "/api/login" in response.location


@pytest.mark.settings(multi_factor_recovery_codes=True)
def test_rc_rescue(app, client, get_message):
    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    tf_authenticate(app, client)

    response = client.post("/mf-recovery-codes", headers=headers)
    codes = response.json["response"]["recovery_codes"]
    assert len(codes) == 5
    logout(client)

    data = dict(email="gal@lp.com", password="password")
    response = client.post("/login", json=data)
    assert response.json["response"]["tf_required"]

    response = client.get("/tf-rescue")
    assert b"Use previously downloaded recovery code" in response.data

    response = client.get("/tf-rescue", headers=headers)
    options = response.json["response"]["recovery_options"]
    assert "recovery_code" in options.keys()
    assert "/mf-recovery" in options["recovery_code"]

    response = client.post(
        "/tf-rescue", data=dict(help_setup="recovery_code"), follow_redirects=False
    )
    assert "/mf-recovery" in response.location


@pytest.mark.settings(multi_factor_recovery_codes=True)
def test_fresh(app, client):
    # Make sure fetching recovery codes is protected with a freshness check.
    headers = {"Accept": "application/json", "Content-Type": "application/json"}

    authenticate(client)
    response = client.post("/mf-recovery-codes", headers=headers)
    codes = response.json["response"]["recovery_codes"]
    assert len(codes) == 5

    reset_fresh(client, app.config["SECURITY_FRESHNESS"])
    response = client.post("/mf-recovery-codes", headers=headers)
    assert response.status_code == 401
    assert response.json["response"]["reauth_required"]

    response = client.post("/verify", json=dict(password="password"))
    assert response.status_code == 200

    response = client.post("/mf-recovery-codes", headers=headers)
    codes = response.json["response"]["recovery_codes"]
    assert len(codes) == 5


@pytest.mark.settings(
    multi_factor_recovery_codes=True,
    multi_factor_recovery_codes_keys=[b"6_WhDTwI1RKJ3_ra9nADCBQbrRywlA88psGsq21xcsU="],
)
def test_rc_json_encrypted(app, client, get_message):
    # Test recovery codes with encryption option
    # gal has two-factor already setup for 'sms'
    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    tf_authenticate(app, client)

    response = client.post("/mf-recovery-codes", headers=headers)
    codes = response.json["response"]["recovery_codes"]
    assert len(codes) == 5

    # endpoint is for unauthenticated only
    response = client.post("/mf-recovery", json=dict(code=codes[0]))
    assert response.status_code == 400
    logout(client)

    response = client.post("/login", json=dict(email="gal@lp.com", password="password"))
    assert response.json["response"]["tf_required"]

    response = client.post("/mf-recovery", json=dict(code=codes[0]))
    assert response.status_code == 200

    # verify actually logged in
    response = client.get("/profile", follow_redirects=False)
    assert response.status_code == 200

    # logout and try again - first code shouldn't work again
    logout(client)
    response = client.post("/login", json=dict(email="gal@lp.com", password="password"))
    assert response.json["response"]["tf_required"]

    response = client.post("/mf-recovery", json=dict(code=codes[0]))
    assert response.status_code == 400
    assert response.json["response"]["errors"][0].encode("utf-8") == get_message(
        "INVALID_RECOVERY_CODE"
    )
    response = client.post("/mf-recovery", json=dict(code=codes[1]))
    assert response.status_code == 200

    # make sure DB actually has encrypted codes!
    with app.test_request_context("/"):
        user = app.security.datastore.find_user(email="gal@lp.com")
        codes = user.mf_recovery_codes
        assert len(codes) == 3
        assert len(codes[0]) == 100


@pytest.mark.settings(
    multi_factor_recovery_codes=True,
    multi_factor_recovery_codes_keys=[b"6_WhDTwI1RKJ3_ra9nADCBQbrRywlA88psGsq21xcsU="],
)
def test_rc_json_encrypted_multi(app, client, get_message):
    # Test recovery codes with encryption option and multiple keys
    # gal has two-factor already setup for 'sms'
    from cryptography.fernet import Fernet

    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    tf_authenticate(app, client)

    response = client.post("/mf-recovery-codes", headers=headers)
    codes = response.json["response"]["recovery_codes"]
    assert len(codes) == 5
    logout(client)

    response = client.post("/login", json=dict(email="gal@lp.com", password="password"))
    assert response.json["response"]["tf_required"]

    response = client.post("/mf-recovery", json=dict(code=codes[0]))
    assert response.status_code == 200

    # verify actually logged in
    response = client.get("/profile", follow_redirects=False)
    assert response.status_code == 200
    logout(client)

    # add a new key to cryptor and verify old code still works
    key2 = Fernet.generate_key()
    newkeys = [key2, b"6_WhDTwI1RKJ3_ra9nADCBQbrRywlA88psGsq21xcsU="]
    app.security.mf_recovery_codes_util.setup_cryptor(newkeys)

    response = client.post("/login", json=dict(email="gal@lp.com", password="password"))
    assert response.json["response"]["tf_required"]
    response = client.post("/mf-recovery", json=dict(code=codes[1]))
    assert response.status_code == 200
    logout(client)

    # creat codes for new user - this should use the new primary key.
    response = client.post(
        "/login", json=dict(email="matt@lp.com", password="password")
    )
    setup_tf_sms(client)
    response = client.post("/mf-recovery-codes", headers=headers)
    matt_codes = response.json["response"]["recovery_codes"]
    logout(client)

    # Now remove older key and codes for gal@lp.com shouldn't work
    app.security._mf_recovery_codes_util.setup_cryptor([key2])
    response = client.post("/login", json=dict(email="gal@lp.com", password="password"))
    assert response.json["response"]["tf_required"]
    response = client.post("/mf-recovery", json=dict(code=codes[2]))
    assert response.status_code == 400
    assert response.json["response"]["errors"][0].encode("utf-8") == get_message(
        "INVALID_RECOVERY_CODE"
    )

    # matts codes should work
    response = client.post(
        "/login", json=dict(email="matt@lp.com", password="password")
    )
    assert response.json["response"]["tf_required"]
    response = client.post("/mf-recovery", json=dict(code=matt_codes[0]))
    assert response.status_code == 200


@pytest.mark.settings(multi_factor_recovery_codes=True)
def test_rc_deleted_on_tf_disable(app, clients, get_message):
    # Disabling 2FA when no other MFA is configured deletes recovery codes so
    # old codes cannot be reused if MFA is later re-enabled.
    client = clients
    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    tf_authenticate(app, client)

    response = client.post("/mf-recovery-codes", headers=headers)
    assert response.status_code == 200
    codes = response.json["response"]["recovery_codes"]
    assert len(codes) == 5

    # Disable 2FA
    response = client.post("/tf-setup", json=dict(setup="disable"))
    assert response.status_code == 200

    # Recovery codes should be deleted
    response = client.get("/mf-recovery-codes", headers=headers)
    assert response.status_code == 200
    assert response.json["response"]["recovery_codes"] == []

    # Re-enable 2FA and verify old recovery codes no longer work
    setup_tf_sms(client)
    logout(client)

    response = client.post("/login", json=dict(email="gal@lp.com", password="password"))
    assert response.json["response"]["tf_required"]

    response = client.get("/tf-rescue", headers=headers)
    assert "recovery_code" not in response.json["response"]["recovery_options"]

    response = client.post("/mf-recovery", json=dict(code=codes[0]))
    assert response.status_code == 400
    assert response.json["response"]["errors"][0].encode("utf-8") == get_message(
        "INVALID_RECOVERY_CODE"
    )

    with app.app_context():
        user = app.security.datastore.find_user(email="gal@lp.com")
        assert app.security.datastore.mf_get_recovery_codes(user) == []


@pytest.mark.settings(multi_factor_recovery_codes=True)
def test_rc_deleted_on_tf_disable_form(app, client, get_message):
    # Form-based 2FA disable also deletes recovery codes.
    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    tf_authenticate(app, client)

    response = client.post("/mf-recovery-codes", headers=headers)
    assert len(response.json["response"]["recovery_codes"]) == 5

    response = client.post(
        "/tf-setup", data=dict(setup="disable"), follow_redirects=True
    )
    assert response.status_code == 200
    assert get_message("TWO_FACTOR_DISABLED") in response.data

    response = client.get("/mf-recovery-codes", headers=headers)
    assert response.json["response"]["recovery_codes"] == []


@pytest.mark.settings(
    multi_factor_recovery_codes=True,
    multi_factor_recovery_codes_delete_on_disable=False,
)
def test_rc_kept_on_tf_disable_when_configured(app, client, get_message):
    # When SECURITY_MULTI_FACTOR_RECOVERY_CODES_DELETE_ON_DISABLE is False,
    # disabling 2FA preserves existing recovery codes.
    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    tf_authenticate(app, client)

    response = client.post("/mf-recovery-codes", headers=headers)
    assert response.status_code == 200
    codes = response.json["response"]["recovery_codes"]
    assert len(codes) == 5

    # Disable 2FA
    response = client.post("/tf-setup", json=dict(setup="disable"))
    assert response.status_code == 200

    # Recovery codes should be preserved
    response = client.get("/mf-recovery-codes", headers=headers)
    assert response.status_code == 200
    assert response.json["response"]["recovery_codes"] == codes

    # Re-enable 2FA and verify existing recovery codes still work
    setup_tf_sms(client)
    logout(client)

    response = client.post("/login", json=dict(email="gal@lp.com", password="password"))
    assert response.json["response"]["tf_required"]

    response = client.post("/mf-recovery", json=dict(code=codes[0]))
    assert response.status_code == 200


class BarrierMfRecoveryForm(MfRecoveryForm):
    # Force both racing requests to validate the (same) recovery code before
    # either gets a chance to consume it.
    test_barrier = threading.Barrier(2)

    def validate(self, **kwargs):
        res = super().validate(**kwargs)
        BarrierMfRecoveryForm.test_barrier.wait(5)
        return res


def _make_recovery_codes(app, email="gal@lp.com"):
    # Create recovery codes directly via the datastore - no code-sending
    # service involved.
    with app.app_context():
        user = app.security.datastore.find_user(email=email)
        codes = app.security.mf_recovery_codes_util.create_recovery_codes(user)
        app.security.datastore.commit()
    return codes


def _stored_recovery_codes(app, email="gal@lp.com"):
    with app.app_context():
        user = app.security.datastore.find_user(email=email)
        return app.security.mf_recovery_codes_util.get_recovery_codes(user)


@pytest.mark.settings(multi_factor_recovery_codes=True)
def test_rc_commit_failure_retry(app, clients, get_message, monkeypatch):
    # A transient DB error at commit time (after the code was validated but
    # before the session is written) must NOT consume the recovery code -
    # the entire operation is rolled back and can be retried.
    from sqlalchemy.exc import OperationalError

    if not isinstance(app.security.datastore, SQLAlchemyUserDatastore):
        pytest.skip("requires a transactional (SQLAlchemy) datastore")

    client = clients
    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    codes = _make_recovery_codes(app)

    response = client.post(
        "/login", json=dict(email="gal@lp.com", password="password"), headers=headers
    )
    assert response.status_code == 200
    assert response.json["response"]["tf_required"]

    # Fail the first commit - simulating a transient DB error.
    real_commit = app.security.datastore.commit
    commits = []

    def flaky_commit():
        commits.append(1)
        if len(commits) == 1:
            raise OperationalError("COMMIT", {}, Exception("database is locked"))
        return real_commit()

    monkeypatch.setattr(app.security.datastore, "commit", flaky_commit)

    # Issuance result: the request errors out - no sign-in, no session written.
    with pytest.raises(OperationalError):
        client.post("/mf-recovery", json=dict(code=codes[0]), headers=headers)
    response = client.get("/profile", headers=headers)
    assert response.status_code == 401

    # Persistent state: the rollback left all codes intact.
    assert sorted(_stored_recovery_codes(app)) == sorted(codes)

    # Next attempt: the same code still works - the operation is recoverable.
    response = client.post("/mf-recovery", json=dict(code=codes[0]), headers=headers)
    assert response.status_code == 200
    response = client.get("/profile", headers=headers)
    assert response.status_code == 200

    # Persistent state: now the code really is consumed.
    remaining = _stored_recovery_codes(app)
    assert codes[0] not in remaining
    assert len(remaining) == len(codes) - 1

    # Next attempt: and it can't be used a second time.
    logout(client)
    response = client.post(
        "/login", json=dict(email="gal@lp.com", password="password"), headers=headers
    )
    assert response.json["response"]["tf_required"]
    response = client.post("/mf-recovery", json=dict(code=codes[0]), headers=headers)
    assert response.status_code == 400
    assert response.json["response"]["errors"][0].encode("utf-8") == get_message(
        "INVALID_RECOVERY_CODE"
    )


@pytest.mark.app_settings(sqlite_use_tempfile=True)
@pytest.mark.settings(
    multi_factor_recovery_codes=True, mf_recovery_form=BarrierMfRecoveryForm
)
def test_rc_racing(app, clients, get_message):
    # Two confirmation pages racing with the SAME valid recovery code -
    # exactly one may actually sign in.
    if not isinstance(app.security.datastore, SQLAlchemyUserDatastore):
        pytest.skip("requires a SQLAlchemy datastore")

    # Fresh 2-party barrier for this run (it is a class attribute).
    BarrierMfRecoveryForm.test_barrier = threading.Barrier(2)

    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    codes = _make_recovery_codes(app)
    code = codes[0]

    def login_and_recover():
        client = app.test_client()
        response = client.post(
            "/login",
            json=dict(email="gal@lp.com", password="password"),
            headers=headers,
        )
        assert response.status_code == 200
        assert response.json["response"]["tf_required"]
        response = client.post("/mf-recovery", json=dict(code=code), headers=headers)
        return client, response

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(login_and_recover) for _ in range(2)]
        raced = [future.result(timeout=30) for future in futures]

    # The race is over - don't synchronize any further form validations.
    BarrierMfRecoveryForm.test_barrier = threading.Barrier(1)

    # Issuance result: exactly one real sign-in.
    statuses = sorted(response.status_code for _, response in raced)
    assert statuses == [200, 400]
    winner_client = [c for c, r in raced if r.status_code == 200][0]
    loser = [(c, r) for c, r in raced if r.status_code == 400][0]
    assert loser[1].json["response"]["errors"][0].encode("utf-8") == get_message(
        "INVALID_RECOVERY_CODE"
    )
    assert winner_client.get("/profile", headers=headers).status_code == 200
    assert loser[0].get("/profile", headers=headers).status_code == 401

    # Persistent state: the code was consumed exactly once.
    remaining = _stored_recovery_codes(app)
    assert code not in remaining
    assert len(remaining) == len(codes) - 1

    # Next attempt: the same code is rejected - it has been used. Other codes
    # are unaffected.
    client = app.test_client()
    response = client.post(
        "/login", json=dict(email="gal@lp.com", password="password"), headers=headers
    )
    assert response.json["response"]["tf_required"]
    response = client.post("/mf-recovery", json=dict(code=code), headers=headers)
    assert response.status_code == 400
    assert response.json["response"]["errors"][0].encode("utf-8") == get_message(
        "INVALID_RECOVERY_CODE"
    )
    response = client.post("/mf-recovery", json=dict(code=codes[1]), headers=headers)
    assert response.status_code == 200
