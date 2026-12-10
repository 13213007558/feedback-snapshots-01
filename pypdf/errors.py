"""
All errors/exceptions pypdf raises and all of the warnings it uses.

Please note that broken PDF files might cause other Exceptions.
"""


class DeprecationError(Exception):
    """Raised when a deprecated feature is used."""


class DependencyError(Exception):
    """
    Raised when a required dependency (a library or module that pypdf depends on)
    is not available or cannot be imported.
    """


class PyPdfError(Exception):
    """Base class for all exceptions raised by pypdf."""


class PdfReadError(PyPdfError):
    """Raised when there is an issue reading a PDF file."""


class PageSizeNotDefinedError(PyPdfError):
    """Raised when the page size of a PDF document is not defined."""


class PdfReadWarning(UserWarning):
    """Issued when there is a potential issue reading a PDF file, but it can still be read."""


class PdfStreamError(PdfReadError):
    """Raised when there is an issue reading the stream of data in a PDF file."""


class PdfStreamFilterError(PdfStreamError):
    """
    Raised when one filter of a stacked filter chain cannot decode its input.

    A stream may be encoded with several filters that are applied one after
    another. Each filter has its own completion marker (for example ``~>`` for
    ASCII85 or ``128`` for RunLengthDecode). If such a marker is missing, the
    failure belongs to that specific link of the chain and to the document
    object holding the stream, not to the image or text parser that happens to
    read the decoded data later on.

    Attributes:
        filter_name: The name of the filter which failed.
        filter_index: The zero-based position of the filter in the chain.
        filter_count: The number of filters in the chain.
        object_reference: The reference of the object containing the chain.
    """

    def __init__(
        self,
        message: str,
        *,
        filter_name: str | None = None,
        filter_index: int | None = None,
        filter_count: int | None = None,
        object_reference: str | None = None,
    ) -> None:
        super().__init__(message)
        self.filter_name = filter_name
        self.filter_index = filter_index
        self.filter_count = filter_count
        self.object_reference = object_reference


class ParseError(PyPdfError):
    """
    Raised when there is an issue parsing (analyzing and understanding the
    structure and meaning of) a PDF file.
    """


class FileNotDecryptedError(PdfReadError):
    """
    Raised when a PDF file that has been encrypted
    (meaning it requires a password to be accessed) has not been successfully
    decrypted.
    """


class WrongPasswordError(FileNotDecryptedError):
    """Raised when the wrong password is used to try to decrypt an encrypted PDF file."""


class EmptyFileError(PdfReadError):
    """Raised when a PDF file is empty or has no content."""


class EmptyImageDataError(PyPdfError):
    """Raised when trying to process an image that has no data."""


STREAM_TRUNCATED_PREMATURELY = "Stream has ended unexpectedly"


class LimitReachedError(PyPdfError):
    """Raised when a limit is reached."""


class XmpDocumentError(PyPdfError, RuntimeError):
    """Raised when the XMP XML document context is invalid or missing."""
