# Copyright (C) 2006  Joe Wreschnig
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 2 of the License, or
# (at your option) any later version.

import struct

from mutagen._util import convert_error

# This is not an exhaustive list of container atoms, but just the
# ones this module needs to peek inside.
_CONTAINERS = [b"moov", b"udta", b"trak", b"mdia", b"meta", b"ilst",
               b"stbl", b"minf", b"moof", b"traf"]
_SKIP_SIZE = {b"meta": 4}


class AtomError(Exception):
    pass


class Atom(object):
    """An individual atom.

    Attributes:
    children -- list child atoms (or None for non-container atoms)
    length -- length of this atom, including length and name
    datalength = -- length of this atom without length, name
    name -- four byte name of the atom, as a str
    offset -- location in the constructor-given fileobj of this atom
    valid -- if the atom lies completely within its containing range
    status -- ``"ok"`` for a valid atom, ``"truncated"`` for one whose
        declared length overruns the file or its parent atom

    An atom whose declared length overruns its containing range keeps its
    stable ``offset`` and the declared ``length``, but is marked with a
    non-valid ``status``. Its payload is only the bytes that really exist
    inside the containing range and never the bytes of the following atom.

    This structure should only be used internally by Mutagen.
    """

    #: the atom is fully contained in its parent
    VALID = "ok"
    #: the atom header was complete but its declared length overruns the
    #: file or the parent atom, so the payload is incomplete
    TRUNCATED = "truncated"

    children = None
    valid = True
    status = VALID

    @convert_error(IOError, AtomError)
    def __init__(self, fileobj, level=0, parent_end=None, file_end=None):
        """May raise AtomError

        ``parent_end`` is the exclusive end of the range this atom has to
        fit into. ``file_end`` is the end of the whole file, used to avoid
        seeking past it. For top level atoms both default to the file size.
        """

        self.offset = fileobj.tell()
        if file_end is None or parent_end is None:
            fileobj.seek(0, 2)
            end_of_file = fileobj.tell()
            fileobj.seek(self.offset, 0)
            if file_end is None:
                file_end = end_of_file
            if parent_end is None:
                parent_end = end_of_file
        self._parent_end = parent_end
        self._file_end = file_end

        try:
            self.length, self.name = struct.unpack(">I4s", fileobj.read(8))
        except struct.error:
            raise AtomError("truncated data")
        self._dataoffset = self.offset + 8
        self._long_size = self.length == 1
        if self._long_size:
            try:
                self.length, = struct.unpack(">Q", fileobj.read(8))
            except struct.error:
                raise AtomError("truncated data")
            self._dataoffset += 8
            if self.length < 16:
                raise AtomError(
                    "64 bit atom length can only be 16 and higher")
        elif self.length == 0:
            if level != 0:
                raise AtomError(
                    "only a top-level atom can have zero length")
            # Only the last atom is supposed to have a zero-length, meaning it
            # extends to the end of file.
            self.length = parent_end - self.offset
        elif self.length < 8:
            raise AtomError(
                "atom length can only be 0, 1 or 8 and higher")

        end = self.offset + self.length
        if end > parent_end:
            # The declared length overruns our containing range. Keep the
            # header at its stable offset, but never treat the following
            # atom's bytes as part of this one.
            self._set_truncated()
            fileobj.seek(parent_end, 0)
            return

        # Historical mutagen versions wrote the size of 64 bit atoms without
        # counting the 8 byte extended header. If such an atom ends within
        # those 8 bytes of its parent, let it reach the parent end so its
        # children aren't cut off. A spec compliant atom with a real sibling
        # ends further than 8 bytes before the parent and stays strict.
        if self._long_size and end < parent_end and parent_end - end <= 8:
            end = parent_end

        if self.name in _CONTAINERS:
            self.children = []
            fileobj.seek(self._dataoffset + _SKIP_SIZE.get(self.name, 0), 0)
            while fileobj.tell() + 8 <= end:
                child = Atom(fileobj, level + 1, end, file_end)
                self.children.append(child)
                if not child.valid:
                    # The rest of this container belongs to the truncated
                    # child, so don't parse its payload as more atoms.
                    break
            fileobj.seek(end, 0)
        else:
            fileobj.seek(end, 0)

    def _set_truncated(self):
        self.valid = False
        self.status = self.TRUNCATED

    @property
    def datalength(self):
        return self.length - (self._dataoffset - self.offset)

    @property
    def available_datalength(self):
        """Payload bytes that really exist within the containing range."""
        available = self._parent_end - self._dataoffset
        return max(0, min(self.datalength, available))

    def read(self, fileobj):
        """Return if all data could be read and the atom payload

        The returned payload is limited to the atom's containing range, so
        a truncated atom can't return the neighbouring atom's bytes.
        """

        fileobj.seek(self._dataoffset, 0)
        length = self.datalength if self.valid else self.available_datalength
        data = fileobj.read(length)
        return len(data) == self.datalength, data

    @staticmethod
    def render(name, data):
        """Render raw atom data."""
        # this raises OverflowError if Py_ssize_t can't handle the atom data
        size = len(data) + 8
        if size <= 0xFFFFFFFF:
            return struct.pack(">I4s", size, name) + data
        else:
            return struct.pack(">I4sQ", 1, name, size + 8) + data

    def findall(self, name, recursive=False):
        """Recursively find all child atoms by specified name."""
        if self.children is not None:
            for child in self.children:
                if child.name == name:
                    yield child
                if recursive:
                    for atom in child.findall(name, True):
                        yield atom

    def __getitem__(self, remaining):
        """Look up a child atom, potentially recursively.

        e.g. atom['udta', 'meta'] => <Atom name='meta' ...>
        """
        if not remaining:
            return self
        elif self.children is None:
            raise KeyError("%r is not a container" % self.name)
        for child in self.children:
            if child.name == remaining[0]:
                return child[remaining[1:]]
        else:
            raise KeyError("%r not found" % remaining[0])

    def __repr__(self):
        cls = self.__class__.__name__
        status = "" if self.valid else ", status=%r" % self.status
        if self.children is None:
            return "<%s name=%r length=%r offset=%r%s>" % (
                cls, self.name, self.length, self.offset, status)
        else:
            children = "\n".join([" " + line for child in self.children
                                  for line in repr(child).splitlines()])
            return "<%s name=%r length=%r offset=%r%s\n%s>" % (
                cls, self.name, self.length, self.offset, status, children)


class Atoms(object):
    """Root atoms in a given file.

    Attributes:
    atoms -- a list of top-level atoms as Atom objects

    This structure should only be used internally by Mutagen.
    """

    @convert_error(IOError, AtomError)
    def __init__(self, fileobj):
        self.atoms = []
        fileobj.seek(0, 2)
        end = fileobj.tell()
        fileobj.seek(0)
        while fileobj.tell() + 8 <= end:
            atom = Atom(fileobj, parent_end=end)
            self.atoms.append(atom)
            if not atom.valid:
                # A truncated atom owns the rest of the file, stop here so
                # its payload isn't reported as further top level atoms.
                break

    def path(self, *names):
        """Look up and return the complete path of an atom.

        For example, atoms.path('moov', 'udta', 'meta') will return a
        list of three atoms, corresponding to the moov, udta, and meta
        atoms.
        """

        path = [self]
        for name in names:
            path.append(path[-1][name, ])
        return path[1:]

    def __contains__(self, names):
        try:
            self[names]
        except KeyError:
            return False
        return True

    def __getitem__(self, names):
        """Look up a child atom.

        'names' may be a list of atoms (['moov', 'udta']) or a string
        specifying the complete path ('moov.udta').
        """

        if isinstance(names, bytes):
            names = names.split(b".")

        for child in self.atoms:
            if child.name == names[0]:
                return child[names[1:]]
        else:
            raise KeyError("%r not found" % names[0])

    def status(self):
        """Classify the top-level atoms by whether their content is fully
        contained in the file.

        Returns a list of ``(offset, name, status)`` tuples, one per top
        level atom, where an atom whose declared length overruns the file
        is reported with `Atom.TRUNCATED`. The offset is stable between
        loads and lets the caller point at the exact bad atom.
        """

        return [(atom.offset, atom.name, atom.status) for atom in self.atoms]

    def __repr__(self):
        return "\n".join([repr(child) for child in self.atoms])
