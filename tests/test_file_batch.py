from io import BytesIO

import pytest
from werkzeug.datastructures import FileStorage

from flask_wtf import FlaskForm
from flask_wtf.file import FileBatch
from flask_wtf.file import MultipleFileField


def make_form_class(**batch_kwargs):
    class UploadForm(FlaskForm):
        class Meta:
            csrf = False

        files = MultipleFileField(validators=[FileBatch(**batch_kwargs)])

    return UploadForm


class RecordingStream:
    """Forward-only stream that records every read."""

    def __init__(self, data, start=0):
        self._buffer = BytesIO(data)
        self._buffer.read(start)
        self._read = start
        self.reads = []

    def read(self, size=-1):
        data = self._buffer.read(size)
        self._read += len(data)
        self.reads.append(data)
        return data

    def seekable(self):
        return False

    def tell(self):
        return self._read


class StorageDouble:
    """Stands in for the real storage backend, recording what it received."""

    def __init__(self):
        self.calls = []

    def __call__(self, files):
        self.calls.append(
            [
                {
                    "name": f.name,
                    "content_type": f.content_type,
                    "data": f.stream.getvalue(),
                }
                for f in files
            ]
        )


def positions_and_names(records):
    return [(r["position"], r["filename"], r["category"]) for r in records]


def test_client_positions_follow_input_order_and_hide_filenames(app, client):
    captured = []
    form_cls = make_form_class(allowed=("txt",))

    @app.route("/moderate", methods=["POST"])
    def moderate():
        form = form_cls()

        if form.validate_on_submit():
            result = form.files.batch_result
            captured.extend(result.log_records())
            return {"ok": True, "committed": result.committed}

        result = form.files.batch_result
        captured.extend(result.log_records())
        return {"ok": False, "issues": result.public()}, 400

    def post(alpha_first):
        pair = [
            (BytesIO(b"alpha"), "cust-42-alpha.txt"),
            (BytesIO(b"beta"), "cust-42-beta.png"),
        ]

        if not alpha_first:
            pair.reverse()

        return client.post(
            "/moderate", data={"files": pair}, content_type="multipart/form-data"
        )

    resp = post(alpha_first=True)
    assert resp.status_code == 400
    assert resp.get_json()["issues"] == [
        {"position": 1, "category": "extension", "retryable": True}
    ]
    assert "cust-42" not in resp.get_data(as_text=True)
    assert positions_and_names(captured) == [
        (0, "cust-42-alpha.txt", None),
        (1, "cust-42-beta.png", "extension"),
    ]

    captured.clear()
    resp = post(alpha_first=False)
    assert resp.status_code == 400
    assert resp.get_json()["issues"] == [
        {"position": 0, "category": "extension", "retryable": True},
    ]
    assert "cust-42" not in resp.get_data(as_text=True)
    assert positions_and_names(captured) == [
        (0, "cust-42-beta.png", "extension"),
        (1, "cust-42-alpha.txt", None),
    ]


def test_recorded_multipart_stream_second_failure_never_commits(req_ctx):
    """A recorded forward-only request stream feeds a storage double.

    The first file passes its per-file checks; the form-level total then
    rejects the batch. Every input must have been read to completion, but
    storage must see nothing because the aggregate conclusion was not known
    while the first file was still being examined.
    """
    storage = StorageDouble()
    form_cls = make_form_class(max_size=100, max_total_size=100, storage=storage)
    streams = [RecordingStream(b"x" * 60), RecordingStream(b"y" * 60)]
    form = form_cls(
        files=[
            FileStorage(streams[0], filename="cust-7-a.bin"),
            FileStorage(streams[1], filename="cust-7-b.bin"),
        ]
    )

    assert not form.validate()
    result = form.files.batch_result
    assert not result.ok
    assert result.public() == [
        {"position": None, "category": "total_size", "retryable": True}
    ]
    assert [b"".join(s.reads) for s in streams] == [b"x" * 60, b"y" * 60]
    assert storage.calls == []
    assert not result.committed
    assert result.files is None
    records = result.log_records()
    assert positions_and_names(records) == [
        (0, "cust-7-a.bin", None),
        (1, "cust-7-b.bin", None),
        (None, None, "total_size"),
    ]
    assert records[-1]["size"] == 120
    assert "cust-7" not in form.files.errors[0]


@pytest.mark.parametrize(
    ("start", "seekable", "expected", "offset"),
    [
        (4, True, b"0123456789", 0),
        (4, False, b"456789", 4),
        (0, True, b"0123456789", 0),
        (0, False, b"0123456789", 0),
    ],
)
def test_storage_receives_defined_bytes_for_each_stream_kind(
    req_ctx, start, seekable, expected, offset
):
    storage = StorageDouble()
    form_cls = make_form_class(storage=storage)

    if seekable:
        stream = BytesIO(b"0123456789")
        stream.read(start)
    else:
        stream = RecordingStream(b"0123456789", start)

    form = form_cls(files=[FileStorage(stream, filename="cust-9-file.txt")])
    assert form.validate()
    result = form.files.batch_result
    assert result.committed
    assert storage.calls[0][0]["data"] == expected
    assert result.files[0].stream.getvalue() == expected
    assert result.log_records()[0]["offset"] == offset
    assert result.log_records()[0]["size"] == len(expected)


def test_rejected_file_does_not_block_another_form(req_ctx):
    storage = StorageDouble()
    form_cls = make_form_class(allowed=("txt",), storage=storage)

    bad = form_cls(
        files=[
            FileStorage(BytesIO(b"good"), filename="cust-1-ok.txt"),
            FileStorage(BytesIO(b"bad"), filename="cust-1-secret.png"),
        ]
    )
    assert not bad.validate()
    assert bad.files.batch_result.public() == [
        {"position": 1, "category": "extension", "retryable": True}
    ]
    assert storage.calls == []
    assert bad.files.data is None
    assert bad.files.raw_data == ()

    good = form_cls(files=[FileStorage(BytesIO(b"fine"), filename="cust-2-ok.txt")])
    assert good.validate()
    assert good.files.batch_result.committed
    assert storage.calls == [[{"name": None, "content_type": None, "data": b"fine"}]]


def test_max_count_is_a_form_level_limit(req_ctx):
    form_cls = make_form_class(max_count=1)
    form = form_cls(
        files=[
            FileStorage(BytesIO(b"a"), filename="cust-3-a.txt"),
            FileStorage(BytesIO(b"b"), filename="cust-3-b.txt"),
        ]
    )

    assert not form.validate()
    result = form.files.batch_result
    assert result.public() == [
        {"position": None, "category": "count", "retryable": True},
    ]
    records = result.log_records()
    assert records[-1]["position"] is None
    assert records[-1]["category"] == "count"
    assert records[-1]["size"] is None


def test_unreadable_stream_is_not_retryable(req_ctx):
    class BrokenStream:
        def read(self, size=-1):
            raise OSError("boom")

        def seekable(self):
            return False

    form_cls = make_form_class()
    form = form_cls(files=[FileStorage(BrokenStream(), filename="cust-4-broken.txt")])

    assert not form.validate()
    assert form.files.batch_result.public() == [
        {"position": 0, "category": "read", "retryable": False},
    ]


def test_empty_field_passes_without_commit(req_ctx):
    storage = StorageDouble()
    form_cls = make_form_class(storage=storage)
    form = form_cls()

    assert form.validate()
    result = form.files.batch_result
    assert result.ok
    assert not result.committed
    assert result.files == []
    assert storage.calls == []


def test_result_repr_errors_and_rerender_hide_filenames(app, req_ctx):
    storage = StorageDouble()
    form_cls = make_form_class(allowed=("txt",), storage=storage)

    with app.test_request_context(method="POST"):
        form = form_cls(
            files=[FileStorage(BytesIO(b"x"), filename="cust-5-secret.png")]
        )
        assert not form.validate()
        result = form.files.batch_result
        assert "cust-5-secret.png" not in repr(result)
        assert "cust-5-secret.png" not in repr(result.issues[0])
        assert "cust-5-secret.png" not in form.files.errors[0]
        assert "cust-5-secret.png" not in str(form.files)
        assert form.files.data is None
        assert result.log_records()[0]["filename"] == "cust-5-secret.png"
        assert storage.calls == []


def _multipart_body(boundary, parts):
    chunks = []

    for name, filename, data in parts:
        chunks.append(f"--{boundary}\r\n".encode())
        chunks.append(
            (
                f'Content-Disposition: form-data; name="{name}"; '
                f'filename="{filename}"\r\n'
            ).encode()
        )
        chunks.append(b"Content-Type: application/octet-stream\r\n\r\n")
        chunks.append(data)
        chunks.append(b"\r\n")

    chunks.append(f"--{boundary}--\r\n".encode())
    return b"".join(chunks)


class RecordingMultipartStream(BytesIO):
    """Request body stream that records every chunk read by the parser."""

    def __init__(self, body):
        super().__init__(body)
        self.reads = []

    def read(self, size=-1):
        data = super().read(size)
        self.reads.append(data)
        return data

    def readinto(self, buffer):
        size = super().readinto(buffer)
        self.reads.append(bytes(buffer[:size]))
        return size


def test_recorded_multipart_request_second_check_never_commits(app, client):
    boundary = "batch-boundary"
    storage = StorageDouble()
    form_cls = make_form_class(max_size=100, max_total_size=100, storage=storage)
    captured = []

    @app.route("/moderate", methods=["POST"])
    def moderate():
        form = form_cls()

        if form.validate_on_submit():
            captured.extend(form.files.batch_result.log_records())
            return {"committed": True}

        captured.extend(form.files.batch_result.log_records())
        return {"issues": form.files.batch_result.public()}, 400

    body = _multipart_body(
        boundary,
        [
            ("files", "cust-70-a.bin", b"x" * 60),
            ("files", "cust-70-b.bin", b"y" * 60),
        ],
    )
    request_stream = RecordingMultipartStream(body)
    resp = client.post(
        "/moderate",
        input_stream=request_stream,
        content_length=len(body),
        content_type=f"multipart/form-data; boundary={boundary}",
    )

    assert resp.status_code == 400
    assert resp.get_json()["issues"] == [
        {"position": None, "category": "total_size", "retryable": True}
    ]
    assert "cust-70" not in resp.get_data(as_text=True)
    assert request_stream.reads
    assert len(b"".join(request_stream.reads)) == len(body)
    assert storage.calls == []
    records = captured
    assert positions_and_names(records) == [
        (0, "cust-70-a.bin", None),
        (1, "cust-70-b.bin", None),
        (None, None, "total_size"),
    ]
    assert records[0]["size"] == records[1]["size"] == 60
    assert records[-1]["size"] == 120


def test_same_name_attachments_swap_order_by_position(app, client):
    form_cls = make_form_class(max_size=100)
    captured = []

    @app.route("/moderate", methods=["POST"])
    def moderate():
        form = form_cls()
        form.validate()
        captured.append(form.files.batch_result.log_records())
        return {"issues": form.files.batch_result.public()}, 400

    def post(big_first):
        pair = [
            (BytesIO(b"b" * 200), "cust-8.bin"),
            (BytesIO(b"s" * 5), "cust-8.bin"),
        ]

        if not big_first:
            pair.reverse()

        return client.post(
            "/moderate", data={"files": pair}, content_type="multipart/form-data"
        )

    resp = post(big_first=True)
    assert resp.get_json()["issues"] == [
        {"position": 0, "category": "size", "retryable": True}
    ]
    assert positions_and_names(captured[-1]) == [
        (0, "cust-8.bin", "size"),
        (1, "cust-8.bin", None),
    ]

    resp = post(big_first=False)
    assert resp.get_json()["issues"] == [
        {"position": 1, "category": "size", "retryable": True}
    ]
    assert positions_and_names(captured[-1]) == [
        (0, "cust-8.bin", None),
        (1, "cust-8.bin", "size"),
    ]


def test_rejected_post_then_good_post_publishes(app, client):
    storage = StorageDouble()
    form_cls = make_form_class(allowed=("txt",), storage=storage)

    @app.route("/moderate", methods=["POST"])
    def moderate():
        form = form_cls()

        if form.validate_on_submit():
            return {"committed": form.files.batch_result.committed}

        return {"issues": form.files.batch_result.public()}, 400

    resp = client.post(
        "/moderate",
        data={
            "files": [
                (BytesIO(b"good"), "cust-80-ok.txt"),
                (BytesIO(b"bad"), "cust-80-secret.png"),
            ]
        },
        content_type="multipart/form-data",
    )
    assert resp.status_code == 400
    assert resp.get_json()["issues"] == [
        {"position": 1, "category": "extension", "retryable": True}
    ]
    assert "cust-80" not in resp.get_data(as_text=True)
    assert storage.calls == []

    resp = client.post(
        "/moderate",
        data={"files": [(BytesIO(b"fine"), "cust-81-ok.txt")]},
        content_type="multipart/form-data",
    )
    assert resp.status_code == 200
    assert resp.get_json() == {"committed": True}
    assert len(storage.calls) == 1
    assert (
        storage.calls[0][0]["filename"] if "filename" in storage.calls[0][0] else True
    )
    assert storage.calls[0][0]["data"] == b"fine"


def test_approved_field_data_is_reusable_after_storage(req_ctx):
    storage = StorageDouble()
    form_cls = make_form_class(storage=storage)
    form = form_cls(files=[FileStorage(BytesIO(b"payload"), filename="cust-90.txt")])

    assert form.validate()
    assert form.files.data[0].read() == b"payload"
    assert form.files.data[0].filename == "cust-90.txt"
    assert storage.calls[0][0]["data"] == b"payload"
