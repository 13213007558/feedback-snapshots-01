"""
test_change_email
~~~~~~~~~~~~~~~~~

Change email functionality tests

:copyright: (c) 2024-2026 by J. Christopher Wagner (jwag).
:license: MIT, see LICENSE for more details.
"""

from contextlib import contextmanager
from datetime import date, timedelta
import re
from urllib.parse import urlsplit

import pytest
from freezegun import freeze_time
from tests.test_oauthglue import MockAuthlibFlaskClient
from tests.test_utils import (
    authenticate,
    capture_flashes,
    init_app_with_options,
    is_authenticated,
    json_authenticate,
    logout,
)
from flask_security import hash_password
from flask_security.signals import (
    change_email_instructions_sent,
    change_email_confirmed,
    user_authenticated,
)

pytestmark = pytest.mark.change_email()


@contextmanager
def capture_change_email_requests():
    change_email_requests = []

    def _on(app, **data):
        change_email_requests.append(data)

    change_email_instructions_sent.connect(_on)

    try:
        yield change_email_requests
    finally:
        change_email_instructions_sent.disconnect(_on)


@pytest.mark.settings(
    change_email_error_view="/change-email", change_email_within=timedelta(seconds=67)
)
def test_ce(app, clients, get_message, outbox):
    @change_email_confirmed.connect_via(app)
    def _on(app, **kwargs):
        assert kwargs["old_email"] == "matt@lp.com"
        assert kwargs["user"].email == "matt2@lp.com"

    authenticate(clients, email="matt@lp.com")

    with capture_change_email_requests() as ce_requests:
        response = clients.post("/change-email", data={"email": "<EMAIL>"})
        assert get_message("INVALID_EMAIL_ADDRESS") in response.data
        assert len(outbox) == 0

        response = clients.post("/change-email", data=dict(email="matt2@lp.com"))
        msg = get_message("CHANGE_EMAIL_SENT", email="matt2@lp.com")
        assert msg in response.data
        assert "matt2@lp.com" == ce_requests[0]["new_email"]
        token = ce_requests[0]["token"]
    assert len(outbox) == 1
    assert "1 minute and 7 seconds" in outbox[0].body

    response = clients.get("/change-email/" + token, follow_redirects=True)
    assert get_message("CHANGE_EMAIL_CONFIRMED") in response.data
    assert is_authenticated(clients, get_message)

    logout(clients)
    authenticate(clients, email="matt2@lp.com")
    assert is_authenticated(clients, get_message)

    # try using link again - should fail
    with capture_flashes() as flashes:
        clients.get("/change-email/" + token, follow_redirects=True)
    assert flashes[0]["message"].encode("utf-8") == get_message("API_ERROR")


def test_ce_json(app, client, get_message, outbox):
    headers = {"Accept": "application/json", "Content-Type": "application/json"}

    @change_email_confirmed.connect_via(app)
    def _on(app, **kwargs):
        assert kwargs["old_email"] == "matt@lp.com"
        assert kwargs["user"].email == "matt2@lp.com"

    json_authenticate(client, email="matt@lp.com")

    with capture_change_email_requests() as ce_requests:
        response = client.post("/change-email", json={"email": "<EMAIL>"})
        assert response.json["response"]["errors"][0].encode("utf-8") == get_message(
            "INVALID_EMAIL_ADDRESS"
        )
        assert len(outbox) == 0

        response = client.post("/change-email", json=dict(email="matt2@lp.com"))
        assert response.status_code == 200
        assert response.json["response"]["current_email"] == "matt@lp.com"
        assert "matt2@lp.com" == ce_requests[0]["new_email"]
        token = ce_requests[0]["token"]
    assert len(outbox) == 1

    response = client.get(
        "/change-email/" + token, headers=headers, follow_redirects=True
    )
    assert get_message("CHANGE_EMAIL_CONFIRMED") in response.data
    assert is_authenticated(client, get_message)

    logout(client)
    authenticate(client, email="matt2@lp.com")
    assert is_authenticated(client, get_message)


@pytest.mark.settings(
    change_email_within=timedelta(minutes=36), change_email_error_view="/change-email"
)
def test_expired_token(client, get_message):
    # Note that we need relatively new-ish date since session cookies also expire.
    with freeze_time(date.today() + timedelta(days=-1)):
        authenticate(client, email="matt@lp.com")
        with capture_change_email_requests() as ce_requests:
            client.post("/change-email", data=dict(email="matt2@lp.com"))

        assert "matt2@lp.com" == ce_requests[0]["new_email"]
        token = ce_requests[0]["token"]

    response = client.get("/change-email/" + token, follow_redirects=True)
    msg = get_message("CHANGE_EMAIL_EXPIRED", within="36 minutes")
    assert msg in response.data


@pytest.mark.settings(
    change_email_within=timedelta(minutes=90),
    change_email_email_template="security/email/change_email_instructions_test",
    email_html=False,
)
def test_template(app, client, get_message, outbox):
    # Check contents of email template - this uses a test template
    # to check all context vars since the default template
    # doesn't have all of them.

    authenticate(client, email="matt@lp.com")
    with capture_change_email_requests() as ce_requests:
        client.post("/change-email", data=dict(email="matt2@lp.com"))
        # check email
        assert outbox[0].recipients[0] == "matt2@lp.com"
        matcher = re.findall(r"\w+:.*", outbox[0].body, re.IGNORECASE)
        # should be 5 - link, email, token, config item, within
        assert matcher[1].split(":")[1] == "matt@lp.com"
        assert matcher[2].split(":")[1] == ce_requests[0]["token"]
        assert matcher[3].split(":")[1] == "True"  # register_blueprint
        assert matcher[4].split(":")[1] == "1 hour and 30 minutes"  # within
        # entire original template is included in this test one
        assert "This link will expire in 1 hour and 30 minutes." in outbox[0].body

        # check link
        _, link = matcher[0].split(":", 1)
        response = client.get(link, follow_redirects=True)
        assert get_message("CHANGE_EMAIL_CONFIRMED") in response.data


@pytest.mark.settings(
    change_email_email_template="security/email/change_email_instructions_test",
    email_html=False,
)
@pytest.mark.babel(babel_default_locale="fr_FR")
def test_template_fr(app, client, get_message, outbox):
    # Check contents of email template - with babel xlation of within
    authenticate(client, email="matt@lp.com")
    with capture_change_email_requests():
        client.post("/change-email", data=dict(email="matt2@lp.com"))
        # check email
        assert outbox[0].recipients[0] == "matt2@lp.com"
        matcher = re.findall(r"\w+:.*", outbox[0].body, re.IGNORECASE)
        assert matcher[4].split(":")[1].replace("\xa0", " ") == "2 heures"


@pytest.mark.settings(return_generic_responses=True)
def test_generic_response(app, client, get_message, outbox):
    authenticate(client, email="matt@lp.com")
    with capture_change_email_requests():
        # first try bad formatted email - should get detailed error
        response = client.post("/change-email", json={"email": "<EMAIL>"})
        assert response.json["response"]["errors"][0].encode("utf-8") == get_message(
            "INVALID_EMAIL_ADDRESS"
        )

        # try existing email - should get same response as if it 'worked'
        response = client.post("/change-email", data=dict(email="gal@lp.com"))
        msg = get_message("CHANGE_EMAIL_SENT", email="gal@lp.com")
        assert msg in response.data
        # but no email was actually sent
        assert len(outbox) == 0


@pytest.mark.settings(
    redirect_host="myui.com:8090",
    redirect_behavior="spa",
    post_change_email_view="/change-email-redirect",
    change_email_error_view="/change-email-error",
)
def test_spa_get(app, client, get_message):
    json_authenticate(client, email="matt@lp.com")

    with capture_change_email_requests() as ce_requests:
        response = client.post("/change-email", data=dict(email="matt2@lp.com"))
        msg = get_message("CHANGE_EMAIL_SENT", email="matt2@lp.com")
        assert msg in response.data
        assert "matt2@lp.com" == ce_requests[0]["new_email"]
        token = ce_requests[0]["token"]
    response = client.get("/change-email/" + token, follow_redirects=False)
    assert response.status_code in [302, 303]
    split = urlsplit(response.headers["Location"])
    assert "myui.com:8090" == split.netloc
    assert "/change-email-redirect" == split.path

    # again - should be an error
    response = client.get("/change-email/" + token, follow_redirects=False)
    assert response.status_code in [302, 303]
    split = urlsplit(response.headers["Location"])
    assert "myui.com:8090" == split.netloc
    assert "/change-email-error" == split.path


@pytest.mark.settings(change_email_error_view="/change-email")
def test_ce_race(app, client, get_message):
    # test that if an email is taken between the link being sent and
    # the user confirming - they get an error

    authenticate(client, email="matt@lp.com")

    with capture_change_email_requests() as ce_requests:
        client.post("/change-email", data=dict(email="matt2@lp.com"))
        token = ce_requests[0]["token"]

    with app.app_context():
        app.security.datastore.create_user(
            email="matt2@lp.com",
            password=hash_password("password"),
        )
        app.security.datastore.commit()
    with capture_flashes() as flashes:
        client.get("/change-email/" + token, follow_redirects=True)
    assert flashes[0]["message"].encode("utf-8") == get_message("API_ERROR")


@pytest.mark.settings(oauth_enable=True, post_login_view="/post_login")
def test_ce_two_letters_delayed_oauth_callback(
    app, sqlalchemy_datastore, get_message, outbox
):
    # Acceptance: a customer changes their notification email while an external
    # (federated) account is linked via the old address. Email confirmation and
    # federated login are each honored on their own merits - a stale email
    # receipt must never reassign the external account to someone who later
    # registers with the same address.
    mock_oauth = MockAuthlibFlaskClient()
    init_app_with_options(
        app, sqlalchemy_datastore, **{"security_args": {"oauth": mock_oauth}}
    )
    client = app.test_client()
    fed_client = app.test_client()

    # Verifiable audit trail of account/contact/association records
    audit = []

    @change_email_instructions_sent.connect_via(app)
    def _on_instructions(sender, **kwargs):
        audit.append(
            ("instructions", kwargs["user"].fs_uniquifier, kwargs["new_email"])
        )

    @change_email_confirmed.connect_via(app)
    def _on_confirmed(sender, **kwargs):
        audit.append(
            (
                "confirmed",
                kwargs["user"].fs_uniquifier,
                kwargs["old_email"],
                kwargs["user"].email,
            )
        )

    @user_authenticated.connect_via(app)
    def _on_auth(sender, **kwargs):
        audit.append(
            ("login", kwargs["user"].fs_uniquifier, tuple(kwargs["authn_via"]))
        )

    with app.app_context():
        matt_uniquifier = app.security.datastore.find_user(
            email="matt@lp.com"
        ).fs_uniquifier

    # The federated login starts now - its callback will arrive late.
    response = fed_client.post("/login/oauthstart/github", follow_redirects=False)
    assert response.status_code in (302, 303)

    authenticate(client, email="matt@lp.com")

    # Two consecutive change-email requests -> two confirmation letters.
    with capture_change_email_requests() as ce_requests:
        client.post("/change-email", data=dict(email="matt2@lp.com"))
        client.post("/change-email", data=dict(email="matt3@lp.com"))
    assert len(outbox) == 2
    assert outbox[0].recipients == ["matt2@lp.com"]
    assert outbox[1].recipients == ["matt3@lp.com"]
    stale_token = ce_requests[0]["token"]
    latest_token = ce_requests[1]["token"]

    # The latest letter is approved - the change completes.
    response = client.get("/change-email/" + latest_token, follow_redirects=True)
    assert get_message("CHANGE_EMAIL_CONFIRMED") in response.data

    # The older receipt is stale and rejected.
    with capture_flashes() as flashes:
        client.get("/change-email/" + stale_token, follow_redirects=True)
    assert flashes[0]["message"].encode("utf-8") == get_message("API_ERROR")

    # The delayed federated callback still carries the OLD address - no account
    # holds it anymore, so it must not log anyone in.
    with capture_flashes() as flashes:
        fed_client.get("/login/oauthresponse/github", follow_redirects=True)
    assert flashes[0]["message"].encode("utf-8") == get_message(
        "IDENTITY_NOT_REGISTERED", id="matt@lp.com"
    )
    assert not is_authenticated(fed_client, get_message)

    # A different person later registers with that same old address.
    with app.app_context():
        app.security.datastore.create_user(
            email="matt@lp.com", password=hash_password("password")
        )
        app.security.datastore.commit()

    # The stale receipt still must not do anything - in particular it can't
    # hand the external account or the changed contact to the newcomer.
    with capture_flashes() as flashes:
        client.get("/change-email/" + stale_token, follow_redirects=True)
    assert flashes[0]["message"].encode("utf-8") == get_message("API_ERROR")

    # Federated login with the CURRENT approved address works on its own merits.
    mock_oauth.github.set_identity("matt3@lp.com")
    response = fed_client.get("/login/oauthresponse/github", follow_redirects=False)
    assert "/post_login" in response.location
    assert is_authenticated(fed_client, get_message)

    # Verify the retained records: account, contact and associations.
    with app.app_context():
        ds = app.security.datastore
        matt = ds.find_user(fs_uniquifier=matt_uniquifier)
        assert matt.email == "matt3@lp.com"
        newcomer = ds.find_user(email="matt@lp.com")
        assert newcomer.fs_uniquifier != matt_uniquifier
        assert ds.find_user(email="matt2@lp.com") is None

    assert audit == [
        ("login", matt_uniquifier, ("password",)),
        ("instructions", matt_uniquifier, "matt2@lp.com"),
        ("instructions", matt_uniquifier, "matt3@lp.com"),
        ("confirmed", matt_uniquifier, "matt@lp.com", "matt3@lp.com"),
        ("login", matt_uniquifier, ("oauth",)),
    ]


@pytest.mark.settings(oauth_enable=True)
def test_ce_plain_user_with_oauth_enabled(
    app, sqlalchemy_datastore, get_message, outbox
):
    # A user without any federated/external account can still complete a
    # normal email change when oauth is enabled.
    init_app_with_options(
        app,
        sqlalchemy_datastore,
        **{"security_args": {"oauth": MockAuthlibFlaskClient()}},
    )
    client = app.test_client()

    authenticate(client, email="jill@lp.com")
    with capture_change_email_requests() as ce_requests:
        client.post("/change-email", data=dict(email="jill2@lp.com"))
        token = ce_requests[0]["token"]
    assert len(outbox) == 1
    assert outbox[0].recipients == ["jill2@lp.com"]

    response = client.get("/change-email/" + token, follow_redirects=True)
    assert get_message("CHANGE_EMAIL_CONFIRMED") in response.data

    logout(client)
    authenticate(client, email="jill2@lp.com")
    assert is_authenticated(client, get_message)
