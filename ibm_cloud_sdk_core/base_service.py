# coding: utf-8

# Copyright 2019, 2024 IBM All Rights Reserved.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import gzip
import io
import logging
import json as json_import
from http.cookiejar import CookieJar
from http import client
from os.path import basename
from typing import Dict, List, Optional, Tuple, Union
from urllib3.util.retry import Retry

import requests
from requests.structures import CaseInsensitiveDict
from requests.exceptions import JSONDecodeError

from ibm_cloud_sdk_core.authenticators import Authenticator
from .api_exception import ApiException
from .authenticator_selection import (
    AuthenticatorSelection,
    attach_selection,
    describe_authenticator,
)
from .detailed_response import DetailedResponse
from .http_adapter import SSLHTTPAdapter
from .token_managers.token_manager import TokenManager
from .utils import (
    has_bad_first_or_last_char,
    is_json_mimetype,
    remove_null_values,
    cleanup_values,
    read_external_sources,
    strip_extra_slashes,
    GzipStream,
)
from .private_helpers import _build_user_agent
from .logger import (
    get_logger,
    LoggingFilter,
)

logger = get_logger()


# pylint: disable=too-many-instance-attributes
# pylint: disable=too-many-locals
class BaseService:
    """Common functionality shared by generated service classes.

    The base service authenticates requests via its authenticator, stores cookies, and
    wraps responses from the service endpoint in DetailedResponse or APIException objects.

    Keyword Arguments:
        service_url: Url to the service endpoint. Defaults to None.
        authenticator: Adds authentication data to service requests. Defaults to None.
        disable_ssl_verification: A flag that indicates whether verification of the server's SSL
            certificate should be disabled or not. Defaults to False.
        enable_gzip_compression: A flag that indicates whether to enable gzip compression on request bodies

    Attributes:
        service_url (str): Url to the service endpoint.
        authenticator (Authenticator): Adds authentication data to service requests.
        disable_ssl_verification (bool): A flag that indicates whether verification of
            the server's SSL certificate should be disabled or not.
        default_headers (dict): A dictionary of headers to be sent with every HTTP request to the service endpoint.
        jar (http.cookiejar.CookieJar): Stores cookies received from the service.
        http_config (dict): A dictionary containing values that control the timeout, proxies, and etc of HTTP requests.
        http_client (Session): A configurable session which can use Transport Adapters to configure retries, timeouts,
            proxies, etc. globally for all requests.
        enable_gzip_compression (bool): A flag that indicates whether to enable gzip compression on request bodies
    Raises:
        ValueError: If Authenticator is not provided or invalid type.
    """

    ERROR_MSG_DISABLE_SSL = (
        'The connection failed because the SSL certificate is not valid. To use a self-signed '
        'certificate, disable verification of the server\'s SSL certificate by invoking the '
        'set_disable_ssl_verification(True) on your service instance and/ or use the '
        'disable_ssl_verification option of the authenticator.'
    )

    def __init__(
        self,
        *,
        service_url: str = None,
        authenticator: Optional[Authenticator] = None,
        disable_ssl_verification: bool = False,
        enable_gzip_compression: bool = False,
    ) -> None:
        self.set_service_url(service_url)
        self.http_client = requests.Session()
        self.http_config = {}
        self.jar = CookieJar()
        self.authenticator = authenticator
        self.disable_ssl_verification = disable_ssl_verification
        self.default_headers = None
        self.enable_gzip_compression = enable_gzip_compression
        self._set_user_agent_header(_build_user_agent())
        self.retry_config = None
        self.http_adapter = SSLHTTPAdapter(_disable_ssl_verification=self.disable_ssl_verification)
        if not self.authenticator:
            raise ValueError('authenticator must be provided')
        if not isinstance(self.authenticator, Authenticator):
            raise ValueError('authenticator should be of type Authenticator')

        # Pin the identity selected for this client instance. Later environment
        # changes cannot rewrite the authenticator or its source for this client.
        self._selected_service_name = None
        self._selection = describe_authenticator(self.authenticator)
        self._attach_selection(self._selection)
        # Per-request provenance for sends performed by this client instance.
        self._request_selections = {}
        self._send_attempts = []
        self._last_selection_attempt = None

        self.http_client.mount('http://', self.http_adapter)
        self.http_client.mount('https://', self.http_adapter)
        # If debug logging is requested, then trigger HTTP message logging as well.
        if logger.isEnabledFor(logging.DEBUG):
            client.HTTPConnection.debuglevel = 1
            # Replace the `print` function in the HTTPClient module to
            # use the debug logger instead of the bare Python print.
            client.print = lambda *args: logger.debug(LoggingFilter.filter_message(" ".join(args)))

    def enable_retries(self, max_retries: int = 4, retry_interval: float = 30.0) -> None:
        """Enable automatic retries on the underlying http client used by the BaseService instance.

        Args:
          max_retries: the maximum number of retries to attempt for a failed retryable request
          retry_interval: the maximum wait time (in seconds) to use for retry attempts.
            In general, if a response includes the Retry-After header, that will be used for
            the wait time associated with the retry attempt.  If the Retry-After header is not
            present, then the wait time is based on an exponential backoff policy with a maximum
            backoff time of "retry_interval".
        """
        self.retry_config = Retry(
            total=max_retries,
            backoff_factor=1.0,
            backoff_max=retry_interval,
            # List of HTTP status codes to retry on in addition to Timeout/Connection Errors
            status_forcelist=[429, 500, 502, 503, 504],
            # List of HTTP methods to retry on
            # Omitting this will default to all methods except POST
            allowed_methods=['HEAD', 'GET', 'PUT', 'DELETE', 'OPTIONS', 'TRACE', 'POST'],
        )
        self.http_adapter = SSLHTTPAdapter(
            max_retries=self.retry_config, _disable_ssl_verification=self.disable_ssl_verification
        )
        self.http_client.mount('http://', self.http_adapter)
        self.http_client.mount('https://', self.http_adapter)
        logger.debug('Enabled retries; max_retries=%d, max_retry_interval=%f', max_retries, retry_interval)

    def disable_retries(self):
        """Remove retry config from http_adapter"""
        self.retry_config = None
        self.http_adapter = SSLHTTPAdapter(_disable_ssl_verification=self.disable_ssl_verification)
        self.http_client.mount('http://', self.http_adapter)
        self.http_client.mount('https://', self.http_adapter)
        logger.debug('Disabled retries')

    def configure_service(self, service_name: str) -> None:
        """Look for external configuration of a service. Set service properties.

        Try to get config from external sources, with the following priority:
        1. Credentials file(ibm-credentials.env)
        2. Environment variables
        3. VCAP Services(Cloud Foundry)

        This method never replaces the authenticator. The identity selected when
        the service was constructed remains bound to the client (and to requests
        prepared before the call), so a later environment switch cannot change who
        signs an already prepared request.

        Args:
            service_name: The service name

        Raises:
            ValueError: If service_name is not a string.
        """
        if not isinstance(service_name, str):
            raise ValueError('Service_name must be of type string.')

        logger.debug('Configuring BaseService instance with service name: %s', service_name)

        config = read_external_sources(service_name)
        if config.get('URL'):
            self.set_service_url(config.get('URL'))
        if config.get('DISABLE_SSL'):
            self.set_disable_ssl_verification(config.get('DISABLE_SSL').lower() == 'true')
        if config.get('ENABLE_GZIP'):
            self.set_enable_gzip_compression(config.get('ENABLE_GZIP').lower() == 'true')
        if config.get('ENABLE_RETRIES'):
            if config.get('ENABLE_RETRIES').lower() == 'true':
                kwargs = {}
                if config.get('MAX_RETRIES'):
                    kwargs["max_retries"] = int(config.get('MAX_RETRIES'))
                if config.get('RETRY_INTERVAL'):
                    kwargs["retry_interval"] = float(config.get('RETRY_INTERVAL'))
                self.enable_retries(**kwargs)

    def _set_user_agent_header(self, user_agent_string: str) -> None:
        self.user_agent_header = {'User-Agent': user_agent_string}
        logger.debug('Set User-Agent: %s', user_agent_string)

    def set_http_config(self, http_config: dict) -> None:
        """Sets the http config dictionary.

        The dictionary can contain values that control the timeout, proxies, and etc of HTTP requests.

        Arguments:
            http_config: Configuration values to customize HTTP behaviors.

        Raises:
            TypeError: http_config is not a dict.
        """
        if isinstance(http_config, dict):
            self.http_config = http_config
            if (
                self.authenticator
                and hasattr(self.authenticator, 'token_manager')
                and isinstance(self.authenticator.token_manager, TokenManager)
            ):
                self.authenticator.token_manager.http_config = http_config
        else:
            raise TypeError("http_config parameter must be a dictionary")

    def set_disable_ssl_verification(self, status: bool = False) -> None:
        """Set the flag that indicates whether verification of
        the server's SSL certificate should be disabled or not.

        Keyword Arguments:
            status: set to true to disable ssl verification (default: {False})
        """
        if self.disable_ssl_verification == status:
            # Do nothing if the state doesn't change.
            return

        self.disable_ssl_verification = status

        self.http_adapter = SSLHTTPAdapter(
            max_retries=self.retry_config, _disable_ssl_verification=self.disable_ssl_verification
        )
        self.http_client.mount('http://', self.http_adapter)
        self.http_client.mount('https://', self.http_adapter)
        logger.debug('Disabled SSL verification in HTTP client')

    def set_service_url(self, service_url: str) -> None:
        """Set the url the service will make HTTP requests too.

        Arguments:
            service_url: The WHATWG URL standard origin ex. https://example.service.com

        Raises:
            ValueError: Improperly formatted service_url
        """
        if has_bad_first_or_last_char(service_url):
            raise ValueError(
                'The service url shouldn\'t start or end with curly brackets or quotes. '
                'Be sure to remove any {} and \" characters surrounding your service url'
            )
        if service_url is not None:
            service_url = service_url.rstrip('/')
        self.service_url = service_url
        logger.debug('Set service URL: %s', service_url)

    def get_http_client(self) -> requests.sessions.Session:
        """Get the http client session currently used by the service.

        Returns:
            The http client session currently used by the service.
        """
        return self.http_client

    def set_http_client(self, http_client: requests.sessions.Session) -> None:
        """Set current http client session

        Arguments:
            http_client: A new requests session client
        """
        if isinstance(http_client, requests.sessions.Session):
            self.http_client = http_client
        else:
            raise TypeError("http_client parameter must be a requests.sessions.Session")

    def get_authenticator(self) -> Authenticator:
        """Get the authenticator currently used by the service.

        Returns:
            The authenticator currently used by the service.
        """
        return self.authenticator

    def get_authenticator_selection(self) -> dict:
        """Return the reportable identity selection for this client.

        The report contains only the authentication mechanism type, a masked
        project code, and the configuration source. It is captured when the client
        was constructed (or when :meth:`select_authenticator_from_environment`
        completed a new selection); reading it does not consult the process
        environment, so it stays accurate after environment changes.

        Returns:
            A dictionary with ``authentication_type``, ``project_code`` and ``source``.
        """
        return dict(self._selection.report)

    def get_request_selection(self, request: dict) -> Optional[dict]:
        """Return the identity selection pinned to a prepared request.

        Args:
            request: A request produced by :meth:`prepare_request`.

        Returns:
            The report for the selection bound to the request, or None if the
            request was not prepared by this client.
        """
        selection = self._request_selections.get(id(request))
        return dict(selection.report) if selection is not None else None

    def get_authentication_report(self) -> dict:
        """Return the client selection and the identity used by each actual send.

        The report is built from the selection pinned at construction and from
        the send attempts recorded immediately before the request is handed to the
        HTTP layer. It never reads the current environment, so historical sends
        keep their own identity even after the environment is replaced.

        Returns:
            A dictionary with the ``selection`` report and a list of ``attempts``.
            Both only expose the authentication mechanism type, the masked project
            code, and the source; each attempt additionally carries a local
            ``attempt`` sequence number for correlation. Credential and
            configuration values are never included.
        """
        return {'selection': dict(self._selection.report), 'attempts': [dict(a) for a in self._send_attempts]}

    def _attach_selection(self, selection: AuthenticatorSelection) -> None:
        """Attach report metadata to the authenticator selected for this client."""
        try:
            attach_selection(self.authenticator, selection)
        except Exception:  # pragma: no cover - defensive only
            pass

    def select_authenticator_from_environment(self, service_name: str) -> AuthenticatorSelection:
        """Select an identity from external configuration and pin it to this client.

        This is the explicit reselection entry point. A complete selection is
        cached on the client and applies to requests prepared from now on; requests
        prepared earlier keep the selection they captured. An incomplete (half)
        configuration is recorded as the latest selection attempt and reported
        with ``complete=False``, but it does not replace the working authenticator,
        so subsequent sends still use the identity that actually signs them.

        Args:
            service_name: The service name used to look up external configuration.

        Returns:
            The :class:`AuthenticatorSelection` for the attempt. Its ``report``
            contains only the mechanism type, masked project code, and source.

        Raises:
            ValueError: If service_name is not a string.
        """
        if not isinstance(service_name, str):
            raise ValueError('Service_name must be of type string.')
        from .get_authenticator import get_authenticator_selection

        selection = get_authenticator_selection(service_name)
        self._last_selection_attempt = selection
        if selection.complete:
            self._selected_service_name = service_name
            self._selection = selection
            self.authenticator = selection.authenticator
            self._attach_selection(selection)
        logger.debug(
            'Identity selection attempt, project=%s, type=%s, source=%s, complete=%s',
            selection.project_code,
            selection.authentication_type,
            selection.source,
            selection.complete,
        )
        return selection

    def get_last_selection_attempt(self) -> Optional[dict]:
        """Return the last explicit selection attempt, including completeness.

        The first three fields are the same reportable projection as
        :meth:`get_authenticator_selection`; ``complete`` is local metadata that
        tells the caller whether the attempt produced a usable identity.
        """
        if self._last_selection_attempt is None:
            return None
        attempt = dict(self._last_selection_attempt.report)
        attempt['complete'] = self._last_selection_attempt.complete
        return attempt

    def __copy__(self):
        """Copy the client while keeping the identity it was constructed with.

        A shallow copy shares the selected authenticator (and therefore the same
        selection provenance) with the original client, but gets independent
        per-request and send-attempt records. Later environment changes or
        reselection on either client cannot rewrite the identity of the other.
        """
        copied = self.__class__.__new__(self.__class__)
        copied.__dict__.update(self.__dict__)
        copied._request_selections = {}
        copied._send_attempts = []
        copied._last_selection_attempt = self._last_selection_attempt
        if copied._selection.authenticator is not None:
            copied._selection = AuthenticatorSelection(
                copied._selection.authentication_type,
                copied._selection.project_code,
                copied._selection.source,
                copied._selection.complete,
                copied.authenticator,
            )
        copied._attach_selection(copied._selection)
        return copied

    def set_default_headers(self, headers: Dict[str, str]) -> None:
        """Set http headers to be sent in every request.

        Arguments:
            headers: A dictionary of headers
        """
        if isinstance(headers, dict):
            self.default_headers = headers
        else:
            raise TypeError("headers parameter must be a dictionary")

    def send(self, request: requests.Request, **kwargs) -> DetailedResponse:
        """Send a request and wrap the response in a DetailedResponse or APIException.

        Args:
            request: The request to send to the service endpoint.

        Raises:
            ApiException: The exception from the API.

        Returns:
            The response from the request.
        """
        # Use a one minute timeout when our caller doesn't give a timeout.
        # http://docs.python-requests.org/en/master/user/quickstart/#timeouts
        kwargs = dict({"timeout": 60}, **kwargs)
        kwargs = dict(kwargs, **self.http_config)

        if self.disable_ssl_verification:
            kwargs['verify'] = False

        # Check to see if the caller specified the 'stream' argument.
        stream_response = kwargs.get('stream') or False

        # Remove the keys we set manually, don't let the user overwrite these.
        reserved_keys = ['method', 'url', 'headers', 'params', 'cookies']
        silent_keys = ['headers']
        for key in reserved_keys:
            if key in kwargs:
                del kwargs[key]
                if key not in silent_keys:
                    logger.warning('"%s" has been removed from the request', key)

        # Authenticate with the identity pinned when this request was prepared.
        # The selection is never re-read from the environment at send time.
        selection = self._request_selections.get(id(request), self._selection)
        self._authenticate(request, selection)
        self._record_send_attempt(selection)

        try:
            logger.debug('Sending HTTP request message')

            response = self.http_client.request(**request, cookies=self.jar, **kwargs)

            logger.debug('Received HTTP response message, status code %d', response.status_code)

            # Process a "success" response.
            if 200 <= response.status_code <= 299:
                if response.status_code == 204 or request['method'] == 'HEAD':
                    # There is no body content for a HEAD response or a 204 response.
                    result = None
                elif stream_response:
                    result = response
                elif not response.text:
                    result = None
                elif is_json_mimetype(response.headers.get('Content-Type')):
                    # If this is a JSON response, then try to unmarshal it.
                    try:
                        result = response.json(strict=False)
                    except JSONDecodeError as err:
                        raise ApiException(
                            code=response.status_code,
                            http_response=response,
                            message='Error processing the HTTP response',
                        ) from err
                else:
                    # Non-JSON response, just use response body as-is.
                    result = response

                return DetailedResponse(response=result, headers=response.headers, status_code=response.status_code)

            # Received error status code from server, raise an APIException.
            raise ApiException(response.status_code, http_response=response)
        except requests.exceptions.SSLError:
            logger.exception(self.ERROR_MSG_DISABLE_SSL)
            raise

    def _authenticate(self, request: dict, selection: AuthenticatorSelection) -> None:
        """Apply the authenticator bound to the request's identity selection."""
        authenticator = selection.authenticator if selection is not None else self.authenticator
        if authenticator is None:
            authenticator = self.authenticator
        if authenticator is None:
            raise ValueError('authenticator must be provided')
        authenticator.authenticate(request)

    def _record_send_attempt(self, selection: AuthenticatorSelection) -> None:
        """Record the identity used by an actual send without exposing credentials."""
        attempt = {'attempt': len(self._send_attempts)}
        if selection is not None:
            attempt.update(selection.report)
        self._send_attempts.append(attempt)

    def set_enable_gzip_compression(self, should_enable_compression: bool = False) -> None:
        """Set value to enable gzip compression on request bodies"""
        self.enable_gzip_compression = should_enable_compression

    def get_enable_gzip_compression(self) -> bool:
        """Get value for enabling gzip compression on request bodies"""
        return self.enable_gzip_compression

    def prepare_request(
        self,
        method: str,
        url: str,
        *,
        headers: Optional[dict] = None,
        params: Optional[dict] = None,
        data: Optional[Union[str, dict]] = None,
        files: Optional[Union[Dict[str, Tuple[str]], List[Tuple[str, Tuple[str, ...]]]]] = None,
        **kwargs,
    ) -> dict:
        """Build a dict that represents an HTTP service request.

        Clean up headers, add default http configuration, convert data
        into json, process files, and merge all into a single request dict.

        Args:
            method: The HTTP method of the request ex. GET, POST, etc.
            url: The origin + pathname according to WHATWG spec.

        Keyword Arguments:
            headers: A dictionary containing the headers to be included in the request.
                    Entries with a value of None will be ignored (excluded).
            params: A dictionary containing the query parameters to be included in the request.
                    Entries with a value of None will be ignored (excluded).
            data: The request body. Converted to json if a dict.
            files: 'files' can be a dictionary (i.e { '<part-name>': (<tuple>)}),
                or a list of tuples [ (<part-name>, (<tuple>))... ]

        Returns:
            Prepared request dictionary.
        """
        # pylint: disable=unused-argument; necessary for kwargs
        request = {'method': method}

        # validate the service url is set
        if not self.service_url:
            raise ValueError('The service_url is required')

        # Combine the service_url and operation path to form the request url.
        # Note: we have already stripped any trailing slashes from the service_url
        # and we know that the operation path ('url') will start with a slash.
        request['url'] = strip_extra_slashes(self.service_url + url)

        headers = remove_null_values(headers) if headers else {}
        headers = cleanup_values(headers)
        headers = CaseInsensitiveDict(headers)
        if self.default_headers is not None:
            headers.update(self.default_headers)
        if 'user-agent' not in headers:
            headers.update(self.user_agent_header)
        request['headers'] = headers

        params = remove_null_values(params)
        params = cleanup_values(params)
        request['params'] = params

        if isinstance(data, str):
            data = data.encode('utf-8')
        elif isinstance(data, dict) and (data or not files):
            data = remove_null_values(data)
            if headers.get('content-type') is None:
                headers.update({'content-type': 'application/json'})
            data = json_import.dumps(data).encode('utf-8')
        request['data'] = data

        # Pin the identity selected for this request. Authentication itself is
        # performed when the request is actually sent, using this pinned
        # selection rather than whatever the process environment says later.
        self._request_selections[id(request)] = self._selection

        # Compress the request body if applicable
        if self.get_enable_gzip_compression() and 'content-encoding' not in headers and request['data'] is not None:
            headers['content-encoding'] = 'gzip'
            request['headers'] = headers
            # If the provided data is a file-like object, we create `GzipStream` which will handle
            # the compression on-the-fly when the requests package starts reading its content.
            # This helps avoid OOM errors when the opened file is too big.
            # In any other cases, we use the in memory compression directly from
            # the `gzip` package for backward compatibility.
            raw_data = request['data']
            request['data'] = GzipStream(raw_data) if isinstance(raw_data, io.IOBase) else gzip.compress(raw_data)

        # Next, we need to process the 'files' argument to try to fill in
        # any missing filenames where possible.
        # 'files' can be a dictionary (i.e { '<part-name>': (<tuple>)} )
        # or a list of tuples [ (<part-name>, (<tuple>))... ]
        # If 'files' is a dictionary we'll convert it to a list of tuples.
        new_files = []
        if files is not None:
            # If 'files' is a dictionary, transform it into a list of tuples.
            if isinstance(files, dict):
                files = remove_null_values(files)
                files = files.items()
            # Next, fill in any missing filenames from file tuples.
            for part_name, file_tuple in files:
                if file_tuple and len(file_tuple) == 3 and file_tuple[0] is None:
                    file = file_tuple[1]
                    if file and hasattr(file, 'name'):
                        filename = basename(file.name)
                        file_tuple = (filename, file_tuple[1], file_tuple[2])
                new_files.append((part_name, file_tuple))
        request['files'] = new_files
        logger.debug('Prepared request [%s %s]', request['method'], request['url'])
        return request

    @staticmethod
    def encode_path_vars(*args: str) -> List[str]:
        """Encode path variables to be substituted into a URL path.

        Arguments:
            args: A list of strings to be URL path encoded

        Returns:
            A list of encoded strings that are safe to substitute into a URL path.
        """
        return (requests.utils.quote(x, safe='') for x in args)

    # The methods below are kept for compatibility and should be removed
    # in the next major release.

    # pylint: disable=protected-access

    @staticmethod
    def _convert_model(val: str) -> None:
        if isinstance(val, str):
            val = json_import.loads(val)
        if hasattr(val, "_to_dict"):
            return val._to_dict()
        return val

    @staticmethod
    def _convert_list(val: list) -> None:
        if isinstance(val, list):
            return ",".join(val)
        return val

    @staticmethod
    def _encode_path_vars(*args) -> None:
        return BaseService.encode_path_vars(*args)
