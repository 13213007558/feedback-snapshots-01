# -*- coding: utf-8 -*-
#
# Copyright (C) 2012-2026 Python Software Foundation.
# See LICENSE.txt and CONTRIBUTORS.txt.
#
"""
Class representing the list of files in a distribution.

Equivalent to distutils.filelist, but fixes some problems.
"""
from collections import OrderedDict
import fnmatch
import logging
import os
import re
import sys

from . import DistlibException
from .compat import fsdecode
from .util import convert_path

__all__ = ['Manifest', 'DirectiveRecord', 'MemberExplanation']

logger = logging.getLogger(__name__)

# a \ followed by some spaces + EOL
_COLLAPSE_PATTERN = re.compile('\\\\w*\n', re.M)
_COMMENTED_LINE = re.compile('#.*?(?=\n)|\n(?=$)', re.M | re.S)

#
# Due to the different results returned by fnmatch.translate, we need
# to do slightly different processing for Python 2.7 and 3.2 ... this needed
# to be brought in for Python 3.6 onwards.
#
_PYTHON_VERSION = sys.version_info[:2]


class DirectiveRecord(dict):
    """A record of one directive processed by a :class:`Manifest`.

    Instances are dictionary-like and also expose the same keys as attributes.
    All file names are relative to the manifest base directory.

    Keys:

    ``index``
        Zero-based position of the directive in the manifest's history.

    ``directive``
        The directive as supplied, or ``None`` for a direct pattern call.

    ``action``
        The action name, e.g. ``'recursive-include'``.

    ``patterns``
        The patterns associated with the directive (a tuple).

    ``directory``
        The directory argument for recursive actions, if any.

    ``dir_pattern``
        The directory pattern for ``graft`` / ``prune``, if any.

    ``matched``
        Sorted relative names matched by this directive.  This includes
        files that were already present (includes) or already absent
        (excludes / prunes).

    ``added`` / ``removed``
        Sorted relative names actually added or removed by this directive.

    ``changed``
        ``True`` if the directive changed the set of manifest members.

    ``matched_only``
        Sorted relative names which matched but were not added or removed.

    ``noop``
        ``True`` if at least one name matched but the directive changed
        nothing.
    """

    def __init__(self, index, directive, action, patterns=None, directory=None, dir_pattern=None):
        super(DirectiveRecord, self).__init__()
        self['index'] = index
        self['directive'] = directive
        self['action'] = action
        self['patterns'] = tuple(patterns) if patterns else ()
        self['directory'] = directory
        self['dir_pattern'] = dir_pattern
        self['matched'] = []
        self['added'] = []
        self['removed'] = []
        self['changed'] = False
        self['matched_only'] = []
        self['noop'] = False

    def __getattr__(self, name):
        try:
            return self[name]
        except KeyError:
            raise AttributeError(name)

    def as_dict(self):
        """Return a plain dictionary representation of this record."""
        return dict(self)


class MemberExplanation(dict):
    """Explain how one path ended up in (or out of) a manifest.

    Instances are dictionary-like and also expose the same keys as attributes.
    ``name`` is always relative to the manifest base directory.

    Keys:

    ``name``
        The relative name of the path.

    ``current`` / ``in_manifest``
        Whether the path is a member of the manifest at the time the
        explanation was produced.

    ``action``
        The last action which affected the path (``'add'`` or ``'remove'``),
        or ``None`` if it was never affected by a tracked operation.

    ``directive``
        The last directive which affected the path, or ``None`` for a direct
        ``add()`` call or an untracked path.

    ``index``
        Index of the last directive which affected the path, or ``None``.

    ``history``
        Ordered list of dictionaries, one per effective change, with keys
        ``index``, ``action`` and ``directive``.

    ``matched_only``
        Indices of directives which matched the path but did not add or
        remove it.

    ``added_by`` / ``removed_by``
        Indices of directives which added / removed the path.
    """

    def __init__(self, name, current, events=(), matched_only=()):
        super(MemberExplanation, self).__init__()
        self['name'] = name
        self['current'] = current
        self['in_manifest'] = current
        history = [dict(index=index, action=action, directive=directive) for index, action, directive in events]
        self['history'] = history
        changed = set(event['index'] for event in history)
        self['matched_only'] = tuple(index for index in matched_only if index not in changed)
        self['added_by'] = tuple(index for index, action, _ in events if action == 'add')
        self['removed_by'] = tuple(index for index, action, _ in events if action == 'remove')
        last = events[-1] if events else None
        if last is None:
            self['action'] = None
            self['directive'] = None
            self['index'] = None
        else:
            index, action, directive = last
            self['index'] = index
            self['action'] = action
            self['directive'] = directive

    def __getattr__(self, name):
        try:
            return self[name]
        except KeyError:
            raise AttributeError(name)

    def as_dict(self):
        """Return a plain dictionary representation of this explanation."""
        return dict(self)


class Manifest(object):
    """
    A list of files built by exploring the filesystem and filtered by applying various
    patterns to what we find there.
    """

    def __init__(self, base=None, track=False, explain=None, provenance=None):
        """
        Initialise an instance.

        :param base: The base directory to explore under.
        :param track: If true, record which directives matched and which
                      actually changed the manifest.  All names exposed by
                      the tracking API are relative to ``base``.
        :param explain: Alias for *track*.
        :param provenance: Alias for *track*.

        The default is off, so existing callers see no behavioural change.
        """
        self.base = os.path.abspath(os.path.normpath(base or os.getcwd()))
        self.prefix = self.base + os.sep
        self.allfiles = None
        self.files = set()
        self.tracking = bool(track or explain or provenance)
        self._records = []
        self._events = OrderedDict()
        self._matches = OrderedDict()
        self._active = None
        self._active_state = None

    #
    # Public API
    #

    def findall(self):
        """Find all files under the base and set ``allfiles`` to the absolute
        pathnames of files found.
        """
        from stat import S_ISREG, S_ISDIR, S_ISLNK

        self.allfiles = allfiles = []
        root = self.base
        stack = [root]
        pop = stack.pop
        push = stack.append

        while stack:
            root = pop()
            names = os.listdir(root)

            for name in names:
                fullname = os.path.join(root, name)

                # Only follow symlinks when checking for regular files.
                stat = os.lstat(fullname)
                mode = stat.st_mode
                if S_ISREG(mode) or (S_ISLNK(mode) and os.path.isfile(fullname)):
                    allfiles.append(fsdecode(fullname))
                elif S_ISDIR(mode) and not S_ISLNK(mode):
                    push(fullname)

    def add(self, item):
        """
        Add a file to the manifest.

        :param item: The pathname to add. This can be relative to the base.
        """
        if not item.startswith(self.prefix):
            item = os.path.join(self.base, item)
        item = os.path.normpath(item)
        known = item in self.files
        self.files.add(item)
        if self.tracking and not known:
            self._note_change(item, 'add')

    def add_many(self, items):
        """
        Add a list of files to the manifest.

        :param items: The pathnames to add. These can be relative to the base.
        """
        for item in items:
            self.add(item)

    def sorted(self, wantdirs=False):
        """
        Return sorted files in directory order
        """

        def add_dir(dirs, d):
            dirs.add(d)
            logger.debug('add_dir added %s', d)
            if d != self.base:
                parent, _ = os.path.split(d)
                assert parent not in ('', '/')
                add_dir(dirs, parent)

        result = set(self.files)  # make a copy!
        if wantdirs:
            dirs = set()
            for f in result:
                add_dir(dirs, os.path.dirname(f))
            result |= dirs
        return [os.path.join(*path_tuple) for path_tuple in sorted(os.path.split(path) for path in result)]

    def clear(self):
        """Clear all collected files and tracked directive history."""
        self.files = set()
        self.allfiles = []
        self._records = []
        self._events = OrderedDict()
        self._matches = OrderedDict()
        self._active = None
        self._active_state = None

    def process_directive(self, directive):
        """
        Process a directive which either adds some files from ``allfiles`` to
        ``files``, or removes some files from ``files``.

        :param directive: The directive to process. This should be in a format
                     compatible with distutils ``MANIFEST.in`` files:

                     http://docs.python.org/distutils/sourcedist.html#commands

        If tracking is enabled, the returned value is a
        :class:`DirectiveRecord` describing the directive; otherwise this
        method returns ``None``, as before.
        """
        # Parse the line: split it up, make sure the right number of words
        # is there, and return the relevant words.  'action' is always
        # defined: it's the first word of the line.  Which of the other
        # three are defined depends on the action; it'll be either
        # patterns, (dir and patterns), or (dirpattern).
        action, patterns, thedir, dirpattern = self._parse_directive(directive)

        record = None
        if self.tracking:
            record = DirectiveRecord(len(self._records), directive, action, patterns, thedir, dirpattern)
            self._records.append(record)
            self._active = record
            self._active_state = set(self.files)

        # OK, now we know that the action is valid and we have the
        # right number of words on the line for that action -- so we
        # can proceed with minimal error-checking.
        if action == 'include':
            for pattern in patterns:
                if not self._include_pattern(pattern, anchor=True):
                    logger.warning('no files found matching %r', pattern)

        elif action == 'exclude':
            for pattern in patterns:
                self._exclude_pattern(pattern, anchor=True)

        elif action == 'global-include':
            for pattern in patterns:
                if not self._include_pattern(pattern, anchor=False):
                    logger.warning('no files found matching %r '
                                   'anywhere in distribution', pattern)

        elif action == 'global-exclude':
            for pattern in patterns:
                self._exclude_pattern(pattern, anchor=False)

        elif action == 'recursive-include':
            for pattern in patterns:
                if not self._include_pattern(pattern, prefix=thedir):
                    logger.warning('no files found matching %r '
                                   'under directory %r', pattern, thedir)

        elif action == 'recursive-exclude':
            for pattern in patterns:
                self._exclude_pattern(pattern, prefix=thedir)

        elif action == 'graft':
            if not self._include_pattern(None, prefix=dirpattern):
                logger.warning('no directories found matching %r', dirpattern)

        elif action == 'prune':
            if not self._exclude_pattern(None, prefix=dirpattern):
                logger.warning('no previously-included directories found '
                               'matching %r', dirpattern)
        else:  # pragma: no cover
            # This should never happen, as it should be caught in
            # _parse_template_line
            raise DistlibException('invalid action %r' % action)

        if record is not None:
            self._finish_record(record)
            self._active = None
            self._active_state = None
        return record

    def records(self):
        """Return a list of :class:`DirectiveRecord` objects.

        Only directives processed while tracking was enabled are included.
        When tracking is disabled this returns an empty list.
        """
        return list(self._records)

    def enable_tracking(self):
        """Enable directive tracking for subsequent directives.

        Tracking can also be enabled at construction time with ``track=True``.
        Enabling it later only affects directives processed afterwards.
        """
        self.tracking = True

    def explain(self, names=None):
        """Explain the final membership of paths in the manifest.

        :param names: An optional iterable of paths to explain.  Paths may be
                      relative to the base or absolute.  If omitted, every
                      path touched by a tracked directive or direct
                      ``add()`` call is explained, along with all current
                      members.

        :return: A dictionary mapping relative names to
                 :class:`MemberExplanation` objects.  All names are relative
                 to the manifest base, so no absolute paths are disclosed.
                 If tracking was not enabled, an empty mapping is returned.
        """
        if not self.tracking:
            return OrderedDict()
        return self._explain(names)

    def explain_member(self, name):
        """Return the :class:`MemberExplanation` for a single path.

        Even if tracking is disabled, this reports the current membership;
        the returned history will simply be empty.  The ``name`` key of the
        result is relative to the manifest base.  A :class:`ValueError` is
        raised for paths outside the base.
        """
        return self._explain([name])[self._relative(name)]

    def explain_final_members(self):
        """Explain only the paths currently present in the manifest.

        :return: A dictionary mapping each final member's relative name to
                 its :class:`MemberExplanation`.  If tracking was not enabled,
                 the explanations have empty histories.
        """
        names = sorted(name for name in (self._relative(path) for path in self.files) if name is not None)
        return self._explain(names)

    def provenance(self, names=None):
        """Alias for :meth:`explain`."""
        return self.explain(names)

    def directive_records(self):
        """Alias for :meth:`records`."""
        return self.records()

    def changed_records(self):
        """Return records for directives which changed the manifest."""
        return [record for record in self._records if record['changed']]

    def matched_only_records(self):
        """Return records for directives which matched but changed nothing."""
        return [record for record in self._records if record['noop']]

    #
    # Tracking helpers
    #

    def _explain(self, names=None):
        if names is None:
            collected = set(self._events)
            for matched in self._matches.values():
                collected.update(matched)
            collected.update(name for name in (self._relative(path) for path in self.files) if name is not None)
            names = sorted(collected)
        result = OrderedDict()
        for name in names:
            key = self._relative(name)
            if key is None:
                raise ValueError('path is outside the manifest base')
            events = self._events.get(key, ())
            current = self._absolute(key) in self.files
            matched = [index for index, paths in self._matches.items() if key in paths]
            result[key] = MemberExplanation(key, current, events, matched)
        return result

    def _relative(self, name):
        """Return *name* relative to the base, using '/' as separator.

        Return ``None`` for paths outside the manifest base.  Only names
        within the project are ever exposed by the tracking API.
        """
        if os.path.isabs(name):
            name = os.path.relpath(name, self.base)
        name = os.path.normpath(name)
        if name == os.pardir or name.startswith(os.pardir + os.sep) or os.path.isabs(name):
            return None
        if name == os.curdir:
            return name
        if os.sep != '/':
            name = name.replace(os.sep, '/')
        return name

    def _absolute(self, name):
        """Return the absolute normalized path for a relative *name*."""
        return os.path.normpath(os.path.join(self.base, name.replace('/', os.sep)))

    def _begin_pattern(self, kind, pattern, prefix):
        """Begin a synthetic record for a direct pattern-helper call."""
        if not self.tracking or self._active is not None:
            return None
        if pattern is None:
            action = 'graft' if kind == 'include' else 'prune'
            record = DirectiveRecord(len(self._records), None, action, [], None, prefix)
        elif prefix is not None:
            action = 'recursive-%s' % kind
            record = DirectiveRecord(len(self._records), None, action, [pattern], prefix, None)
        else:
            record = DirectiveRecord(len(self._records), None, kind, [pattern])
        self._records.append(record)
        self._active = record
        self._active_state = set(self.files)
        return record

    def _end_pattern(self, record):
        if record is not None:
            self._finish_record(record)
            self._active = None
            self._active_state = None

    def _note_match(self, path):
        record = self._active
        if record is None:
            return
        name = self._relative(path)
        if name is not None:
            self._matches.setdefault(record['index'], set()).add(name)

    def _note_change(self, path, action):
        name = self._relative(path)
        if name is None:
            return
        record = self._active
        index = None if record is None else record['index']
        directive = None if record is None else record['directive']
        self._events.setdefault(name, []).append((index, action, directive))

    def _finish_record(self, record):
        before = self._active_state
        after = set(self.files)
        matched = set(self._matches.get(record['index'], ()))
        added = sorted(name for name in (self._relative(path) for path in after - before) if name is not None)
        removed = sorted(name for name in (self._relative(path) for path in before - after) if name is not None)
        added_set, removed_set = set(added), set(removed)
        matched_only = sorted(name for name in matched if name not in added_set and name not in removed_set)
        record['matched'] = sorted(matched)
        record['added'] = added
        record['removed'] = removed
        record['changed'] = bool(added or removed)
        record['matched_only'] = matched_only
        record['noop'] = bool(matched_only) and not record['changed']

    #
    # Private API
    #

    def _parse_directive(self, directive):
        """
        Validate a directive.
        :param directive: The directive to validate.
        :return: A tuple of action, patterns, thedir, dir_patterns
        """
        words = directive.split()
        if not words:
            raise DistlibException('empty directive')
        if len(words) == 1 and words[0] not in ('include', 'exclude', 'global-include', 'global-exclude',
                                                'recursive-include', 'recursive-exclude', 'graft', 'prune'):
            # no action given, let's use the default 'include'
            words.insert(0, 'include')

        action = words[0]
        patterns = thedir = dir_pattern = None

        if action in ('include', 'exclude', 'global-include', 'global-exclude'):
            if len(words) < 2:
                raise DistlibException('%r expects <pattern1> <pattern2> ...' % action)

            patterns = [convert_path(word) for word in words[1:]]

        elif action in ('recursive-include', 'recursive-exclude'):
            if len(words) < 3:
                raise DistlibException('%r expects <dir> <pattern1> <pattern2> ...' % action)

            thedir = convert_path(words[1])
            patterns = [convert_path(word) for word in words[2:]]

        elif action in ('graft', 'prune'):
            if len(words) != 2:
                raise DistlibException('%r expects a single <dir_pattern>' % action)

            dir_pattern = convert_path(words[1])

        else:
            raise DistlibException('unknown action %r' % action)

        return action, patterns, thedir, dir_pattern

    def _include_pattern(self, pattern, anchor=True, prefix=None, is_regex=False):
        """Select strings (presumably filenames) from 'self.files' that
        match 'pattern', a Unix-style wildcard (glob) pattern.

        Patterns are not quite the same as implemented by the 'fnmatch'
        module: '*' and '?'  match non-special characters, where "special"
        is platform-dependent: slash on Unix; colon, slash, and backslash on
        DOS/Windows; and colon on Mac OS.

        If 'anchor' is true (the default), then the pattern match is more
        stringent: "*.py" will match "foo.py" but not "foo/bar.py".  If
        'anchor' is false, both of these will match.

        If 'prefix' is supplied, then only filenames starting with 'prefix'
        (itself a pattern) and ending with 'pattern', with anything in between
        them, will match.  'anchor' is ignored in this case.

        If 'is_regex' is true, 'anchor' and 'prefix' are ignored, and
        'pattern' is assumed to be either a string containing a regex or a
        regex object -- no translation is done, the regex is just compiled
        and used as-is.

        Selected strings will be added to self.files.

        Return True if files are found.
        """
        # XXX docstring lying about what the special chars are?
        found = False
        pattern_re = self._translate_pattern(pattern, anchor, prefix, is_regex)
        record = self._begin_pattern('include', pattern, prefix)

        try:
            # delayed loading of allfiles list
            if self.allfiles is None:
                self.findall()

            for name in self.allfiles:
                if pattern_re.search(name):
                    if self.tracking:
                        self._note_match(name)
                        if name not in self.files:
                            self._note_change(name, 'add')
                    self.files.add(name)
                    found = True
        finally:
            self._end_pattern(record)
        return found

    def _exclude_pattern(self, pattern, anchor=True, prefix=None, is_regex=False):
        """Remove strings (presumably filenames) from 'files' that match
        'pattern'.

        Other parameters are the same as for 'include_pattern()', above.
        The list 'self.files' is modified in place. Return True if files are
        found.

        This API is public to allow e.g. exclusion of SCM subdirs, e.g. when
        packaging source distributions
        """
        found = False
        pattern_re = self._translate_pattern(pattern, anchor, prefix, is_regex)
        record = self._begin_pattern('exclude', pattern, prefix)

        try:
            for f in list(self.files):
                if pattern_re.search(f):
                    if self.tracking:
                        self._note_match(f)
                        self._note_change(f, 'remove')
                    self.files.remove(f)
                    found = True
            if self.tracking and self._active is not None:
                # Also record candidates which match the pattern but were not
                # present in the manifest: those rules matched but changed nothing.
                if self.allfiles is None:
                    self.findall()
                for name in self.allfiles:
                    if pattern_re.search(name):
                        self._note_match(name)
        finally:
            self._end_pattern(record)
        return found

    def _translate_pattern(self, pattern, anchor=True, prefix=None, is_regex=False):
        """Translate a shell-like wildcard pattern to a compiled regular
        expression.

        Return the compiled regex.  If 'is_regex' true,
        then 'pattern' is directly compiled to a regex (if it's a string)
        or just returned as-is (assumes it's a regex object).
        """
        if is_regex:
            if isinstance(pattern, str):
                return re.compile(pattern)
            else:
                return pattern

        if _PYTHON_VERSION > (3, 2):
            # ditch start and end characters
            start, _, end = self._glob_to_re('_').partition('_')

        if pattern:
            pattern_re = self._glob_to_re(pattern)
            if _PYTHON_VERSION > (3, 2):
                assert pattern_re.startswith(start) and pattern_re.endswith(end)
        else:
            pattern_re = ''

        base = re.escape(os.path.join(self.base, ''))
        if prefix is not None:
            # ditch end of pattern character
            if _PYTHON_VERSION <= (3, 2):
                empty_pattern = self._glob_to_re('')
                prefix_re = self._glob_to_re(prefix)[:-len(empty_pattern)]
            else:
                prefix_re = self._glob_to_re(prefix)
                assert prefix_re.startswith(start) and prefix_re.endswith(end)
                prefix_re = prefix_re[len(start):len(prefix_re) - len(end)]
            sep = os.sep
            if os.sep == '\\':
                sep = r'\\'
            if _PYTHON_VERSION <= (3, 2):
                pattern_re = '^' + base + sep.join((prefix_re, '.*' + pattern_re))
            else:
                pattern_re = pattern_re[len(start):len(pattern_re) - len(end)]
                pattern_re = r'%s%s%s%s.*%s%s' % (start, base, prefix_re, sep, pattern_re, end)
        else:  # no prefix -- respect anchor flag
            if anchor:
                if _PYTHON_VERSION <= (3, 2):
                    pattern_re = '^' + base + pattern_re
                else:
                    pattern_re = r'%s%s%s' % (start, base, pattern_re[len(start):])

        return re.compile(pattern_re)

    def _glob_to_re(self, pattern):
        """Translate a shell-like glob pattern to a regular expression.

        Return a string containing the regex.  Differs from
        'fnmatch.translate()' in that '*' does not match "special characters"
        (which are platform-specific).
        """
        pattern_re = fnmatch.translate(pattern)

        # '?' and '*' in the glob pattern become '.' and '.*' in the RE, which
        # IMHO is wrong -- '?' and '*' aren't supposed to match slash in Unix,
        # and by extension they shouldn't match such "special characters" under
        # any OS.  So change all non-escaped dots in the RE to match any
        # character except the special characters (currently: just os.sep).
        sep = os.sep
        if os.sep == '\\':
            # we're using a regex to manipulate a regex, so we need
            # to escape the backslash twice
            sep = r'\\\\'
        escaped = r'\1[^%s]' % sep
        pattern_re = re.sub(r'((?<!\\)(\\\\)*)\.', escaped, pattern_re)
        return pattern_re
