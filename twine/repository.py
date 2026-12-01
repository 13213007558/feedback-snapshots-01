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
import logging
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Set, Tuple

import requests
import requests_toolbelt
import rich.progress
from rich import print

from twine import package as package_file
from twine.utils import make_requests_session

LEGACY_PYPI = "https://pypi.python.org/"
LEGACY_TEST_PYPI = "https://testpypi.python.org/"
WAREHOUSE = "https://upload.pypi.org/"
OLD_WAREHOUSE = "https://upload.pypi.io/"
TEST_WAREHOUSE = "https://test.pypi.org/"
WAREHOUSE_WEB = "https://pypi.org/"

logger = logging.getLogger(__name__)


class UploadProgress(NamedTuple):
    """Provenance for one upload attempt's multipart read progress.

    Every field is a cumulative byte count for the current attempt. The
    ``artifact_*`` counters describe the distribution payload and the optional
    ``gpg_signature`` payload; the ``envelope_*`` counters describe multipart
    framing, headers, metadata fields, and other protocol overhead. ``bytes_read``
    and ``total_bytes`` are the wire-level body counts used by the progress
    display, and always equal ``artifact + signature + envelope``.

    A retry starts a new attempt with fresh counters rather than continuing from
    the bytes shown for the failed attempt.
    """

    attempt: int
    artifact_bytes: int
    artifact_total: int
    signature_bytes: int
    signature_total: int
    envelope_bytes: int
    envelope_total: int
    bytes_read: int
    total_bytes: int


ProgressCallback = Callable[[UploadProgress], None]


def _clamp(value: int, lower: int, upper: int) -> int:
    return max(lower, min(value, upper))


def _payload_spans(
    encoder: requests_toolbelt.MultipartEncoder,
) -> Dict[str, Tuple[int, int]]:
    """Return the wire-body byte span of each multipart payload field.

    ``MultipartEncoder`` streams boundary, headers, payload, and separator in
    order. Computing offsets from each part's already-known lengths avoids
    seeking or re-reading the distribution file used by the encoder.
    """
    span: Dict[str, Tuple[int, int]] = {}
    boundary_line = len(encoder.boundary) + len(b"\r\n")

    cursor = 0
    for part in encoder.parts:
        body_start = cursor + boundary_line + len(part.headers)
        payload_len = part.len - len(part.headers)
        for name in ("content", "gpg_signature"):
            disposition = f'name="{name}"'.encode()
            if disposition in part.headers:
                span[name] = (body_start, body_start + payload_len)
                break
        cursor = body_start + payload_len + len(b"\r\n")

    return span


class Repository:
    def __init__(
        self,
        repository_url: str,
        username: Optional[str],
        password: Optional[str],
        disable_progress_bar: bool = False,
        progress_callback: Optional[ProgressCallback] = None,
    ) -> None:
        self.url = repository_url

        self.session = make_requests_session()
        # requests.Session.auth should be Union[None, Tuple[str, str], ...]
        # But username or password could be None
        # See TODO for utils.RepositoryConfig
        self.session.auth = (
            (username or "", password or "") if username or password else None
        )
        logger.info(f"username: {username if username else '<empty>'}")
        logger.info(f"password: <{'hidden' if password else 'empty'}>")

        # Working around https://github.com/python/typing/issues/182
        self._releases_json_data: Dict[str, Dict[str, Any]] = {}
        self.disable_progress_bar = disable_progress_bar
        # Shared by the terminal progress bar and any scripting caller.
        self.progress_callback = progress_callback
        self.last_progress: Optional[UploadProgress] = None

    def close(self) -> None:
        self.session.close()

    @staticmethod
    def _convert_metadata_to_list_of_tuples(
        data: package_file.PackageMetadata,
    ) -> List[Tuple[str, Any]]:
        # This does what ``warehouse.forklift.parse_form_metadata()`` does, in reverse.
        data_to_send: List[Tuple[str, Any]] = []
        for key, value in data.items():
            if key == "gpg_signature":
                assert isinstance(value, tuple)
                data_to_send.append((key, value))
            elif key == "project_urls":
                assert isinstance(value, dict)
                for name, url in value.items():
                    data_to_send.append((key, f"{name}, {url}"))
            elif key == "keywords":
                assert isinstance(value, list)
                data_to_send.append((key, ", ".join(value)))
            elif isinstance(value, (list, tuple)):
                data_to_send.extend((key, item) for item in value)
            else:
                assert isinstance(value, str)
                data_to_send.append((key, value))
        return data_to_send

    def set_certificate_authority(self, cacert: Optional[str]) -> None:
        if cacert:
            self.session.verify = cacert

    def set_client_certificate(self, clientcert: Optional[str]) -> None:
        if clientcert:
            self.session.cert = clientcert

    def _upload(
        self, package: package_file.PackageFile, attempt: int = 1
    ) -> requests.Response:
        print(f"Uploading {package.basefilename}")

        metadata = package.metadata_dictionary()
        data_to_send = self._convert_metadata_to_list_of_tuples(metadata)
        data_to_send.append((":action", "file_upload"))
        data_to_send.append(("protocol_version", "1"))
        with open(package.filename, "rb") as fp:
            data_to_send.append(
                (
                    "content",
                    (package.basefilename, fp, "application/octet-stream"),
                )
            )
            encoder = requests_toolbelt.MultipartEncoder(data_to_send)
            spans = _payload_spans(encoder)

            artifact_total = 0
            signature_total = 0
            if "content" in spans:
                start, end = spans["content"]
                artifact_total = end - start
            if "gpg_signature" in spans:
                start, end = spans["gpg_signature"]
                signature_total = end - start

            def describe(bytes_read: int) -> UploadProgress:
                artifact_bytes = 0
                signature_bytes = 0
                if "content" in spans:
                    start, end = spans["content"]
                    artifact_bytes = _clamp(bytes_read - start, 0, artifact_total)
                if "gpg_signature" in spans:
                    start, end = spans["gpg_signature"]
                    signature_bytes = _clamp(bytes_read - start, 0, signature_total)

                envelope_bytes = bytes_read - artifact_bytes - signature_bytes
                return UploadProgress(
                    attempt=attempt,
                    artifact_bytes=artifact_bytes,
                    artifact_total=artifact_total,
                    signature_bytes=signature_bytes,
                    signature_total=signature_total,
                    envelope_bytes=envelope_bytes,
                    envelope_total=encoder.len - artifact_total - signature_total,
                    bytes_read=bytes_read,
                    total_bytes=encoder.len,
                )

            # Start every attempt with a fresh zero snapshot so that a transport
            # closed before reading anything cannot report the previous
            # attempt's final values.
            self.last_progress = describe(0)
            if self.progress_callback is not None:
                self.progress_callback(self.last_progress)

            with rich.progress.Progress(
                "[progress.percentage]{task.percentage:>3.0f}%",
                rich.progress.BarColumn(),
                rich.progress.DownloadColumn(),
                "•",
                rich.progress.TimeRemainingColumn(
                    compact=True,
                    elapsed_when_finished=True,
                ),
                "•",
                rich.progress.TransferSpeedColumn(),
                disable=self.disable_progress_bar,
            ) as progress:
                task_id = progress.add_task("", total=encoder.len)

                def report(
                    monitor: requests_toolbelt.MultipartEncoderMonitor,
                ) -> None:
                    snapshot = describe(monitor.bytes_read)
                    self.last_progress = snapshot
                    if self.progress_callback is not None:
                        self.progress_callback(snapshot)
                    progress.update(task_id, completed=snapshot.bytes_read)

                monitor = requests_toolbelt.MultipartEncoderMonitor(encoder, report)

                resp = self.session.post(
                    self.url,
                    data=monitor,
                    allow_redirects=False,
                    headers={"Content-Type": monitor.content_type},
                )

        return resp

    def upload(
        self, package: package_file.PackageFile, max_redirects: int = 5
    ) -> requests.Response:
        number_of_redirects = 0
        while number_of_redirects < max_redirects:
            # A fresh multipart body is prepared for every attempt, so progress
            # restarts from zero at the beginning of the same distribution.
            resp = self._upload(package, attempt=number_of_redirects + 1)

            if resp.status_code == requests.codes.OK:
                return resp
            if 500 <= resp.status_code < 600:
                number_of_redirects += 1
                logger.warning(
                    f'Received "{resp.status_code}: {resp.reason}"'
                    "\nPackage upload appears to have failed."
                    f" Retry {number_of_redirects} of {max_redirects}."
                )
            else:
                return resp

        return resp

    def package_is_uploaded(
        self, package: package_file.PackageFile, bypass_cache: bool = False
    ) -> bool:
        """Determine if a package has been uploaded to PyPI already.

        .. warning:: This does not support indexes other than PyPI or TestPyPI

        :param package:
            The package file that will otherwise be uploaded.
        :type package:
            :class:`~twine.package.PackageFile`
        :param bypass_cache:
            Force a request to PyPI.
        :type bypass_cache:
            bool
        :returns:
            True if package has already been uploaded, False otherwise
        :rtype:
            bool
        """
        # NOTE(sigmavirus24): Not all indices are PyPI and pypi.io doesn't
        # have a similar interface for finding the package versions.
        if not self.url.startswith((LEGACY_PYPI, WAREHOUSE, OLD_WAREHOUSE)):
            return False

        safe_name = package.safe_name
        releases = None

        if not bypass_cache:
            releases = self._releases_json_data.get(safe_name)

        if releases is None:
            url = f"{LEGACY_PYPI}pypi/{safe_name}/json"
            headers = {"Accept": "application/json"}
            response = self.session.get(url, headers=headers)
            if response.status_code == 200:
                releases = response.json()["releases"]
            else:
                releases = {}
            self._releases_json_data[safe_name] = releases

        packages = releases.get(package.version, [])

        for uploaded_package in packages:
            if uploaded_package["filename"] == package.basefilename:
                return True

        return False

    def release_urls(self, packages: List[package_file.PackageFile]) -> Set[str]:
        if self.url.startswith(WAREHOUSE):
            url = WAREHOUSE_WEB
        elif self.url.startswith(TEST_WAREHOUSE):
            url = TEST_WAREHOUSE
        else:
            return set()

        return {
            f"{url}project/{package.safe_name}/{package.version}/"
            for package in packages
        }

    def verify_package_integrity(self, package: package_file.PackageFile) -> None:
        # TODO(sigmavirus24): Add a way for users to download the package and
        # check its hash against what it has locally.
        pass
