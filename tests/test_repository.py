# Copyright 2015 Ian Cordasco
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
import builtins
import io
import logging
from contextlib import contextmanager

import packaging
import pretend
import pytest
import requests
from packaging import version
from requests_toolbelt.multipart import encoder as multipart_encoder

from twine import package
from twine import repository
from twine import utils


@pytest.fixture()
def default_repo():
    return repository.Repository(
        repository_url=utils.DEFAULT_REPOSITORY,
        username="username",
        password="password",
    )


def test_gpg_signature_structure_is_preserved():
    """Preserve 'gpg_signature' key when converting metadata."""
    data = {
        "gpg_signature": ("filename.asc", "filecontent"),
    }

    tuples = repository.Repository._convert_metadata_to_list_of_tuples(data)
    assert tuples == [("gpg_signature", ("filename.asc", "filecontent"))]


def test_iterables_are_flattened():
    """Flatten iterable metadata to list of tuples."""
    data = {
        "platform": ["UNKNOWN"],
    }

    tuples = repository.Repository._convert_metadata_to_list_of_tuples(data)
    assert tuples == [("platform", "UNKNOWN")]

    data = {
        "platform": ["UNKNOWN", "ANOTHERPLATFORM"],
    }

    tuples = repository.Repository._convert_metadata_to_list_of_tuples(data)
    assert tuples == [("platform", "UNKNOWN"), ("platform", "ANOTHERPLATFORM")]


def test_all_metadata_fields_are_flattened(monkeypatch):
    """Verify that package metadata fields are correctly flattened."""
    if version.Version(packaging.__version__) < version.Version("24.1"):
        # All metadata fields up to metadata version 2.3
        metadata = open("tests/fixtures/everything.metadata23")
    else:
        # All metadata fields up to metadata version 2.4
        metadata = open("tests/fixtures/everything.metadata24")
    monkeypatch.setattr(package.wheel.Wheel, "read", metadata.read)
    filename = "tests/fixtures/twine-4.0.2-py3-none-any.whl"
    data = package.PackageFile.from_filename(
        filename, comment="comment"
    ).metadata_dictionary()
    tuples = repository.Repository._convert_metadata_to_list_of_tuples(data)
    # Verifies that all metadata fields parsed by ``packaging.metadata`` are
    # correctly flattened into a list of (str, str) tuples. This does not
    # apply to the ``gpg_signature`` field, but this field is not added here
    # as there are specific tests for it.
    for key, value in tuples:
        assert isinstance(key, str)
        assert isinstance(value, str)


def test_set_client_certificate(default_repo):
    """Set client certificate for session."""
    assert default_repo.session.cert is None

    default_repo.set_client_certificate(("/path/to/cert", "/path/to/key"))
    assert default_repo.session.cert == ("/path/to/cert", "/path/to/key")


def test_set_certificate_authority(default_repo):
    """Set certificate authority for session."""
    assert default_repo.session.verify is True

    default_repo.set_certificate_authority("/path/to/cert")
    assert default_repo.session.verify == "/path/to/cert"


def test_make_user_agent_string(default_repo):
    """Add twine to User-Agent session header."""
    assert "twine/" in default_repo.session.headers["User-Agent"]


def response_with(**kwattrs):
    resp = requests.Response()
    for attr, value in kwattrs.items():
        if hasattr(resp, attr):
            setattr(resp, attr, value)

    return resp


def test_package_is_uploaded_404s(default_repo):
    """Return False when the project API response status isn't 200."""
    default_repo.session = pretend.stub(
        get=lambda url, headers: response_with(status_code=404)
    )
    package = pretend.stub(safe_name="fake", version="2.12.0")

    assert default_repo.package_is_uploaded(package) is False


def test_package_is_uploaded_200s_with_no_releases(default_repo):
    """Return False when the list of releases for a project is empty."""
    default_repo.session = pretend.stub(
        get=lambda url, headers: response_with(
            status_code=200, _content=b'{"releases": {}}', _content_consumed=True
        ),
    )
    package = pretend.stub(safe_name="fake", version="2.12.0")

    assert default_repo.package_is_uploaded(package) is False


def test_package_is_uploaded_with_releases_using_cache(default_repo):
    """Return True when the package is in the releases cache."""
    default_repo._releases_json_data = {"fake": {"0.1": [{"filename": "fake.whl"}]}}
    package = pretend.stub(
        safe_name="fake",
        version="0.1",
        basefilename="fake.whl",
    )

    assert default_repo.package_is_uploaded(package) is True


def test_package_is_uploaded_with_releases_not_using_cache(default_repo):
    """Return True when the package is in the list of releases for a project."""
    default_repo.session = pretend.stub(
        get=lambda url, headers: response_with(
            status_code=200,
            _content=b'{"releases": {"0.1": [{"filename": "fake.whl"}]}}',
            _content_consumed=True,
        ),
    )
    package = pretend.stub(
        safe_name="fake",
        version="0.1",
        basefilename="fake.whl",
    )

    assert default_repo.package_is_uploaded(package, bypass_cache=True) is True


def test_package_is_uploaded_different_filenames(default_repo):
    """Return False when the package is not in the list of releases for a project."""
    default_repo.session = pretend.stub(
        get=lambda url, headers: response_with(
            status_code=200,
            _content=b'{"releases": {"0.1": [{"filename": "fake.whl"}]}}',
            _content_consumed=True,
        ),
    )
    package = pretend.stub(
        safe_name="fake",
        version="0.1",
        basefilename="foo.whl",
    )

    assert default_repo.package_is_uploaded(package) is False


@pytest.mark.parametrize("disable_progress_bar", [True, False])
def test_disable_progress_bar_is_forwarded_to_rich(
    monkeypatch, tmpdir, disable_progress_bar, default_repo
):
    """Toggle display of upload progress bar."""

    @contextmanager
    def ProgressStub(*args, **kwargs):
        assert "disable" in kwargs
        assert kwargs["disable"] == disable_progress_bar
        yield pretend.stub(
            add_task=lambda description, total: None,
            update=lambda task_id, completed: None,
        )

    monkeypatch.setattr(repository.rich.progress, "Progress", ProgressStub)
    default_repo.disable_progress_bar = disable_progress_bar

    default_repo.session = pretend.stub(
        post=lambda url, data, allow_redirects, headers: response_with(status_code=200)
    )

    fakefile = tmpdir.join("fake.whl")
    fakefile.write(".")

    def dictfunc():
        return {"name": "fake"}

    package = pretend.stub(
        safe_name="fake",
        metadata=pretend.stub(version="2.12.0"),
        basefilename="fake.whl",
        filename=str(fakefile),
        metadata_dictionary=dictfunc,
    )

    default_repo.upload(package)


def test_upload_retry(tmpdir, default_repo, caplog):
    """Print retry messages when the upload response indicates a server error."""
    default_repo.disable_progress_bar = True

    default_repo.session = pretend.stub(
        post=lambda url, data, allow_redirects, headers: response_with(
            status_code=500, reason="Internal server error"
        )
    )

    fakefile = tmpdir.join("fake.whl")
    fakefile.write(".")

    package = pretend.stub(
        safe_name="fake",
        metadata=pretend.stub(version="2.12.0"),
        basefilename="fake.whl",
        filename=str(fakefile),
        metadata_dictionary=lambda: {"name": "fake"},
    )

    # Upload with default max_redirects of 5
    default_repo.upload(package)

    assert caplog.messages == [
        (
            'Received "500: Internal server error"\n'
            f"Package upload appears to have failed. Retry {i} of 5."
        )
        for i in range(1, 6)
    ]

    caplog.clear()

    # Upload with custom max_redirects of 3
    default_repo.upload(package, 3)

    assert caplog.messages == [
        (
            'Received "500: Internal server error"\n'
            f"Package upload appears to have failed. Retry {i} of 3."
        )
        for i in range(1, 4)
    ]


@pytest.mark.parametrize(
    "package_meta,repository_url,release_urls",
    [
        # Single package
        (
            [("fake", "2.12.0")],
            utils.DEFAULT_REPOSITORY,
            {"https://pypi.org/project/fake/2.12.0/"},
        ),
        # Single package to testpypi
        (
            [("fake", "2.12.0")],
            utils.TEST_REPOSITORY,
            {"https://test.pypi.org/project/fake/2.12.0/"},
        ),
        # Multiple packages (faking a wheel and an sdist)
        (
            [("fake", "2.12.0"), ("fake", "2.12.0")],
            utils.DEFAULT_REPOSITORY,
            {"https://pypi.org/project/fake/2.12.0/"},
        ),
        # Multiple releases
        (
            [("fake", "2.12.0"), ("fake", "2.12.1")],
            utils.DEFAULT_REPOSITORY,
            {
                "https://pypi.org/project/fake/2.12.0/",
                "https://pypi.org/project/fake/2.12.1/",
            },
        ),
        # Not pypi
        ([("fake", "2.12.0")], "http://devpi.example.com", set()),
        # No packages
        ([], utils.DEFAULT_REPOSITORY, set()),
    ],
)
def test_release_urls(package_meta, repository_url, release_urls):
    """Generate a set of PyPI release URLs for a list of packages."""
    packages = [
        pretend.stub(safe_name=name, version=version) for name, version in package_meta
    ]

    repo = repository.Repository(
        repository_url=repository_url,
        username="username",
        password="password",
    )

    assert repo.release_urls(packages) == release_urls


def test_package_is_uploaded_incorrect_repo_url():
    """Return False when using an incorrect repository URL."""
    repo = repository.Repository(
        repository_url="https://bad.repo.com/legacy",
        username="username",
        password="password",
    )

    repo.url = "https://bad.repo.com/legacy"

    assert repo.package_is_uploaded(None) is False


@pytest.mark.parametrize(
    "username, password, messages",
    [
        (None, None, ["username: <empty>", "password: <empty>"]),
        ("", "", ["username: <empty>", "password: <empty>"]),
        ("username", "password", ["username: username", "password: <hidden>"]),
    ],
)
def test_logs_username_and_password(username, password, messages, caplog):
    caplog.set_level(logging.INFO, "twine")

    repository.Repository(
        repository_url=utils.DEFAULT_REPOSITORY,
        username=username,
        password=password,
    )

    assert caplog.messages == messages


class RecordingMultipartBody:
    """A transport stand-in that consumes a multipart body in small chunks.

    ``stop_after`` simulates a server that reads part of the request body
    before replying with ``status_code``. Each chunk is resolved against the
    original distribution / signature files, so tests can compare what the
    server actually consumed with what the progress callback reported.
    """

    def __init__(self, contents, signature=None, stop_after=None, status_code=200):
        self.contents = contents
        self.signature = signature
        self.stop_after = stop_after
        self.status_code = status_code
        self.chunk_size = 16
        self.body = b""
        self.payload_bytes = {"content": 0, "gpg_signature": 0}
        self.content_type = ""
        self.spans = {}

    def consume(self, monitor):
        self.content_type = monitor.content_type
        self.spans = repository._payload_spans(monitor.encoder)
        while self.stop_after is None or len(self.body) < self.stop_after:
            size = self.chunk_size
            if self.stop_after is not None:
                size = min(size, self.stop_after - len(self.body))
            chunk = monitor.read(size)
            if not chunk:
                break
            self.body += chunk
        for name, (lo, hi) in self.spans.items():
            self.payload_bytes[name] = max(0, min(hi, len(self.body)) - lo)
        return response_with(status_code=self.status_code, reason="Stand-in reply")


def _upload_package(tmpdir, signed=False):
    contents = b"distribution payload"
    signature = b"signature bytes" if signed else None
    path = tmpdir.join("fake.whl")
    path.write_binary(contents)

    def metadata_dictionary():
        data = {"name": "fake"}
        if signature is not None:
            data["gpg_signature"] = ("fake.whl.asc", signature)
        return data

    package = pretend.stub(
        safe_name="fake",
        metadata=pretend.stub(version="2.12.0"),
        basefilename="fake.whl",
        filename=str(path),
        metadata_dictionary=metadata_dictionary,
    )
    return package, contents, signature


def _probe_artifact_span(default_repo, package, contents):
    """Return the wire span of the distribution field without reading it."""
    probe_fields = package.metadata_dictionary()
    data_to_send = default_repo._convert_metadata_to_list_of_tuples(probe_fields)
    data_to_send.append((":action", "file_upload"))
    data_to_send.append(("protocol_version", "1"))
    data_to_send.append(
        (
            "content",
            (package.basefilename, io.BytesIO(contents), "application/octet-stream"),
        )
    )
    probe = multipart_encoder.MultipartEncoder(data_to_send)
    return repository._payload_spans(probe)["content"]


def _run_recording_upload(default_repo, package, bodies):
    calls = []

    def post(url, data, allow_redirects, headers):
        body = bodies[len(calls)]
        calls.append(body)
        return body.consume(data)

    default_repo.session = pretend.stub(post=post)
    default_repo.upload(package)
    return calls


@pytest.mark.parametrize("disable_progress_bar", [False, True])
def test_progress_restarts_on_retry_with_signed_distribution(
    tmpdir, default_repo, disable_progress_bar, monkeypatch
):
    """The failed attempt's bytes are replaced, not accumulated.

    The first request reads the signed artifact part-way and fails; the retry
    must read the same artifact and signature again, and callback snapshots
    keep payload bytes separate from multipart framing. With the progress
    display disabled the same snapshots remain available and the unfinished
    attempt stays visibly incomplete.
    """
    default_repo.disable_progress_bar = disable_progress_bar
    snapshots = []
    default_repo.progress_callback = snapshots.append

    package, contents, signature = _upload_package(tmpdir, signed=True)
    assert signature is not None

    start, end = _probe_artifact_span(default_repo, package, contents)
    stop_after = (start + end) // 2
    assert start < stop_after < end

    first = RecordingMultipartBody(
        contents, signature, stop_after=stop_after, status_code=500
    )
    second = RecordingMultipartBody(contents, signature, status_code=200)
    _run_recording_upload(default_repo, package, [first, second])

    # The failed request read part of the artifact; the retry received both
    # payloads in full.
    assert 0 < first.payload_bytes["content"] < len(contents)
    assert first.payload_bytes["gpg_signature"] == len(signature)
    assert second.payload_bytes["content"] == len(contents)
    assert second.payload_bytes["gpg_signature"] == len(signature)
    assert second.body != first.body

    by_attempt = {1: [], 2: []}
    for snapshot in snapshots:
        by_attempt[snapshot.attempt].append(snapshot)

    assert by_attempt[1][-1].bytes_read == first.stop_after
    assert by_attempt[1][-1].artifact_bytes == first.payload_bytes["content"]
    assert by_attempt[1][-1].signature_bytes == len(signature)
    assert by_attempt[1][-1].bytes_read < by_attempt[1][-1].total_bytes

    # The retry emits a fresh zero snapshot before reading the same artifact
    # again, rather than continuing from the failed attempt's byte counter.
    assert by_attempt[2][0].attempt == 2
    assert by_attempt[2][0].bytes_read == 0
    assert by_attempt[2][0].artifact_bytes == 0
    assert by_attempt[2][0].signature_bytes == 0
    assert by_attempt[2][0].total_bytes == by_attempt[1][0].total_bytes
    assert [s.attempt for s in by_attempt[1]] == [1] * len(by_attempt[1])
    assert [s.attempt for s in by_attempt[2]] == [2] * len(by_attempt[2])

    for snapshot in snapshots:
        assert snapshot.bytes_read == (
            snapshot.artifact_bytes
            + snapshot.signature_bytes
            + snapshot.envelope_bytes
        )
        assert snapshot.total_bytes == (
            snapshot.artifact_total
            + snapshot.signature_total
            + snapshot.envelope_total
        )
        assert snapshot.artifact_bytes <= snapshot.artifact_total
        assert snapshot.signature_bytes <= snapshot.signature_total

    final = snapshots[-1]
    assert final.attempt == 2
    assert final.artifact_bytes == final.artifact_total == len(contents)
    assert final.signature_bytes == final.signature_total == len(signature)
    assert final.bytes_read == final.total_bytes
    assert final.envelope_total > 0

    # Progress callbacks must not cause an additional open of the artifact.
    opens = []
    original_open = builtins.open

    def recording_open(path, mode="r", *args, **kwargs):
        opens.append((path, mode))
        return original_open(path, mode, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", recording_open)
    snapshots.clear()
    package, contents, _ = _upload_package(tmpdir)
    _run_recording_upload(default_repo, package, [RecordingMultipartBody(contents)])

    assert snapshots
    assert [path for path, mode in opens if mode == "rb"] == [str(package.filename)]


def test_progress_reports_artifact_and_envelope_separately(tmpdir, default_repo):
    """Unsigned uploads still separate distribution bytes from framing."""
    default_repo.disable_progress_bar = True
    package, contents, _ = _upload_package(tmpdir)
    snapshots = []
    default_repo.progress_callback = snapshots.append

    _run_recording_upload(default_repo, package, [RecordingMultipartBody(contents)])

    assert len(snapshots) > 0
    assert snapshots[-1].artifact_bytes == len(contents)
    assert snapshots[-1].artifact_total == len(contents)
    assert snapshots[-1].signature_bytes == 0
    assert snapshots[-1].signature_total == 0
    assert snapshots[-1].envelope_bytes > 0
    assert snapshots[-1].bytes_read == snapshots[-1].total_bytes


@pytest.mark.parametrize("disable_progress_bar", [False, True])
def test_rich_task_tracks_wire_bytes_while_callback_tracks_payload(
    monkeypatch, tmpdir, default_repo, disable_progress_bar
):
    """The terminal display and callback share one snapshot sequence.

    The terminal task reports wire bytes (payload + multipart framing) against
    the encoder total; the callback exposes payload totals separately. This
    holds with the progress display both enabled and disabled.
    """
    default_repo.disable_progress_bar = disable_progress_bar
    package, contents, _ = _upload_package(tmpdir)
    snapshots = []
    default_repo.progress_callback = snapshots.append

    tasks = {}

    @contextmanager
    def ProgressStub(*args, **kwargs):
        assert kwargs["disable"] == disable_progress_bar

        class StubTask:
            total = None
            completed = None

        task = StubTask()

        def add_task(description, total):
            task.total = total
            return task

        def update(task_id, completed):
            task.completed = completed

        yield pretend.stub(add_task=add_task, update=update, tasks=[task])
        tasks["task"] = task

    monkeypatch.setattr(repository.rich.progress, "Progress", ProgressStub)
    default_repo.session = pretend.stub(
        post=lambda url, data, allow_redirects, headers: RecordingMultipartBody(
            contents
        ).consume(data)
    )
    default_repo.upload(package)

    task = tasks["task"]
    final = snapshots[-1]
    assert task.total == final.total_bytes
    assert task.completed == final.bytes_read
    assert task.total > final.artifact_total


@pytest.mark.parametrize("disable_progress_bar", [False, True])
def test_closed_transport_leaves_unfinished_attempt_progress(
    tmpdir, default_repo, disable_progress_bar
):
    """A failed retry cannot inherit the previous attempt's progress."""
    default_repo.disable_progress_bar = disable_progress_bar
    snapshots = []
    default_repo.progress_callback = snapshots.append

    package, contents, signature = _upload_package(tmpdir, signed=True)
    assert signature is not None
    start, end = _probe_artifact_span(default_repo, package, contents)
    stop_after = (start + end) // 2

    bodies = []

    def post(url, data, allow_redirects, headers):
        if not bodies:
            body = RecordingMultipartBody(
                contents, signature, stop_after=stop_after, status_code=500
            )
        else:
            body = RecordingMultipartBody(contents, signature, stop_after=0)
        bodies.append(body)
        if len(bodies) == 2:
            raise requests.ConnectionError("transport closed")
        return body.consume(data)

    default_repo.session = pretend.stub(post=post)

    with pytest.raises(requests.ConnectionError):
        default_repo.upload(package)

    by_attempt = {1: [], 2: []}
    for snapshot in snapshots:
        by_attempt[snapshot.attempt].append(snapshot)

    first = by_attempt[1][-1]
    assert first.artifact_bytes > 0
    assert first.bytes_read < first.total_bytes

    # The closed second attempt reports zero bytes read, so the caller can tell
    # the retry did not consume any part of the distribution.
    second = default_repo.last_progress
    assert second is not None
    assert second.attempt == 2
    assert second.bytes_read == 0
    assert second.artifact_bytes == 0
    assert second.signature_bytes == 0
    assert second.bytes_read < second.total_bytes
