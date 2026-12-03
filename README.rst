A Python interface to libarchive. It uses the standard ctypes_ module to
dynamically load and access the C library.

.. _ctypes: https://docs.python.org/3/library/ctypes.html

Installation
============

    pip install libarchive-c

Compatibility
=============

python
------

python-libarchive-c is currently tested with python 3.12 and 3.13.

If you find an incompatibility with older versions you can send us a small patch,
but we won't accept big changes.

libarchive
----------

python-libarchive-c may not work properly with obsolete versions of libarchive such as the ones included in MacOS. In that case you can install a recent version of libarchive (e.g. with ``brew install libarchive`` on MacOS) and use the ``LIBARCHIVE`` environment variable to point python-libarchive-c to it::

    export LIBARCHIVE=/usr/local/Cellar/libarchive/3.3.3/lib/libarchive.13.dylib

Usage
=====

Import::

    import libarchive

Extracting archives
-------------------

To extract an archive, use the ``extract_file`` function::

    os.chdir('/path/to/target/directory')
    libarchive.extract_file('test.zip')

Alternatively, the ``extract_memory`` function can be used to extract from a buffer,
and ``extract_fd`` from a file descriptor.

The ``extract_*`` functions all have an integer ``flags`` argument which is passed
directly to the C function ``archive_write_disk_set_options()``. You can import
the ``EXTRACT_*`` constants from the ``libarchive.extract`` module and see the
official description of each flag in the ``archive_write_disk(3)`` man page.

By default, when the ``flags`` argument is ``None``, the ``SECURE_NODOTDOT``,
``SECURE_NOABSOLUTEPATHS`` and ``SECURE_SYMLINKS`` flags are passed to
libarchive, unless the current directory is the root (``/``).

Reading archives
----------------

To read an archive, use the ``file_reader`` function::

    with libarchive.file_reader('test.7z') as archive:
        for entry in archive:
            for block in entry.get_blocks():
                ...

Alternatively, the ``memory_reader`` function can be used to read from a buffer,
``fd_reader`` from a file descriptor, ``stream_reader`` from a stream object
(which must support the standard ``readinto`` method), and ``custom_reader``
from anywhere using callbacks.

To learn about the attributes of the ``entry`` object, see the ``libarchive/entry.py``
source code or run ``help(libarchive.entry.ArchiveEntry)`` in a Python shell.

Displaying progress
~~~~~~~~~~~~~~~~~~~

If your program processes large archives, you can keep track of its progress
with the ``bytes_read`` attribute. Here's an example of a progress bar using
`tqdm <https://pypi.org/project/tqdm/>`_::

    with tqdm(total=os.stat(archive_path).st_size, unit='bytes') as pbar, \
         libarchive.file_reader(archive_path) as archive:
        for entry in archive:
            ...
            pbar.update(archive.bytes_read - pbar.n)

Creating archives
-----------------

To create an archive, use the ``file_writer`` function::

    from libarchive.entry import FileType

    with libarchive.file_writer('test.tar.gz', 'ustar', 'gzip') as archive:
        # Add the `libarchive/` directory and everything in it (recursively),
        # then the `README.rst` file.
        archive.add_files('libarchive/', 'README.rst')
        # Add a regular file defined from scratch.
        data = b'foobar'
        archive.add_file_from_memory('../escape-test', len(data), data)
        # Add a directory defined from scratch.
        early_epoch = (42, 42)  # 1970-01-01 00:00:42.000000042
        archive.add_file_from_memory(
            'metadata-test', 0, b'',
            filetype=FileType.DIRECTORY, permission=0o755, uid=4242, gid=4242,
            atime=early_epoch, mtime=early_epoch, ctime=early_epoch, birthtime=early_epoch,
        )

Alternatively, the ``memory_writer`` function can be used to write to a memory buffer,
``fd_writer`` to a file descriptor, and ``custom_writer`` to a callback function.

For each of those functions, the mandatory second argument is the archive format,
and the optional third argument is the compression format (called “filter” in
libarchive). The acceptable values are listed in ``libarchive.ffi.WRITE_FORMATS``
and ``libarchive.ffi.WRITE_FILTERS``.

Symbolic links
~~~~~~~~~~~~~~

By default, libarchive preserves symbolic links. If you want it to resolve the
links and archive the files they point to instead, pass ``symlink_mode='logical'``
when calling the ``add_files`` method. If you do that, an ``ArchiveError``
exception will be raised when a symbolic link points to a nonexistent file.

File metadata codecs
--------------------

By default, UTF-8 is used to read and write file attributes from and to archives.
A different codec can be specified through the ``header_codec`` arguments of the
``*_reader`` and ``*_writer`` functions. Example::

    with libarchive.file_writer('test.tar', 'ustar', header_codec='cp037') as archive:
        ...
    with file_reader('test.tar', header_codec='cp037') as archive:
        ...

In addition to file paths (``pathname`` and ``linkpath``), the specified codec is
used to encode and decode user and group names (``uname`` and ``gname``).

Extended attributes
-------------------

``ArchiveEntry`` exposes the extended attributes of a member as a
``name -> bytes`` mapping::

    with libarchive.file_reader('input.pax.tar') as archive:
        for entry in archive:
            print(entry.pathname, entry.xattrs)

    entry.xattrs = {'user.public-label': b'approved'}  # replaces all xattrs
    entry.set_xattr('user.public-label', b'approved')
    entry.clear_xattrs()
    entry.remove_xattr('user.private')

Whether xattrs survive in the output depends on the archive format: ``pax``
and ``pax_restricted`` store them in extended headers (libarchive emits both
``SCHILY.xattr.*`` and ``LIBARCHIVE.xattr.*`` records), while ``ustar``,
``v7tar``, ``gnutar``, ``zip`` and ``cpio`` silently drop them in the
libarchive builds this project is tested with. Use
``libarchive.dlp.probe_format_xattr_capability(format)`` to confirm the
actual round-trip capability of the loaded libarchive before choosing a
route.

DLP-safe external archiving and reconciliation
----------------------------------------------

The ``libarchive.dlp`` module implements the rule that an external archive may
only carry *registered* extended attributes. The permit list is a JSON file
(see ``examples/dlp-xattr/xattr-allowlist.json``) listing the attribute names
that are allowed to leave. Both member-creation entry points are enforced:

* copying members out of an input package: the unregistered xattrs are removed
  from the live ``archive_entry`` C struct before ``write_header`` (a
  Python-side list alone is insufficient because ``add_entries`` writes the
  raw entry);
* creating new members from internal files on disk: the OS xattrs are read,
  filtered through the permit list and attached to a freshly built entry.

The originals (the input package and the internal files) are never modified,
so readers of the originals still see the complete attribute set.

The business-facing verification entry is the ``libarchive.dlp`` command
module (also installed as ``libarchive-dlp``)::

    # Build and run the canonical acceptance scenario in a work directory:
    # two sources (one copied package entry, one disk file), each with one
    # registered public and one unregistered internal xattr; a pax route that
    # preserves xattrs, a ustar local config that cannot represent them, a
    # fail-closed reject run and an unfiltered-copy leak contrast.
    python -m libarchive.dlp demo --workdir ./dlp-demo

    # Confirm which output formats can actually save xattrs in this environment
    python -m libarchive.dlp capabilities pax ustar zip

    # Run one export from a JSON local configuration (the demo writes runnable
    # configs and a permit list into its work directory; reusable templates
    # live in examples/dlp-xattr/)
    python -m libarchive.dlp export dlp-demo/export-pax.json

    # Reopen a delivered package and reconcile it with the permit list and
    # the originals (exit codes: 0 compliant, 2 policy rejection,
    # 3 format-induced xattr loss, 4 forbidden-xattr leak, 5 error)
    python -m libarchive.dlp verify dlp-demo/deliver/external-pax.tar \
        --allowlist dlp-demo/xattr-allowlist.json \
        --original-package dlp-demo/sources/input-package.pax.tar \
        --internal-file dlp-demo/sources/internal-note.txt=disk-source/internal-note.txt

The reconciliation report keeps the two required failure modes distinct:
``policy_rejected`` means the export was refused before any package was
written (``mode: "reject"``; the ``export-reject.json`` run exits with code
2 and leaves no archive), whereas ``format_xattr_unsupported`` means a
package exists and its members are intact but the format could not store even
the registered attributes (the ustar run exits with code 3). A package that
actually carries an unregistered attribute is reported as
``forbidden_xattr_leak`` and the verify command exits with code 4 (the demo
includes an unfiltered-copy contrast that the gate catches). The scenario is
covered by ``tests/test_xattr_dlp.py``; a machine-readable summary is written
to ``dlp-demo/demo-report.json``.

License
=======

`CC0 Public Domain Dedication <http://creativecommons.org/publicdomain/zero/1.0/>`_
