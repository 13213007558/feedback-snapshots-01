"""Test diskcache.persistent.Deque."""

import pickle
import shutil
import tempfile
from unittest import mock

import pytest

import diskcache as dc
from diskcache.core import ENOVAL


def rmdir(directory):
    try:
        shutil.rmtree(directory)
    except OSError:
        pass


@pytest.fixture
def deque():
    deque = dc.Deque()
    yield deque
    rmdir(deque.directory)


def test_init():
    directory = tempfile.mkdtemp()
    sequence = list('abcde')
    deque = dc.Deque(sequence, None)

    assert deque == sequence

    rmdir(deque.directory)
    del deque

    rmdir(directory)
    deque = dc.Deque(sequence, directory)

    assert deque.directory == directory
    assert deque == sequence

    other = dc.Deque(directory=directory)

    assert other == deque

    del deque
    del other
    rmdir(directory)


def test_getsetdel(deque):
    sequence = list('abcde')
    assert len(deque) == 0

    for key in sequence:
        deque.append(key)

    assert len(deque) == len(sequence)

    for index in range(len(sequence)):
        assert deque[index] == sequence[index]

    for index in range(len(sequence)):
        deque[index] = index

    for index in range(len(sequence)):
        assert deque[index] == index

    for index in range(len(sequence)):
        if index % 2:
            del deque[-1]
        else:
            del deque[0]

    assert len(deque) == 0


def test_append(deque):
    deque.maxlen = 3
    for item in 'abcde':
        deque.append(item)
    assert deque == 'cde'


def test_appendleft(deque):
    deque.maxlen = 3
    for item in 'abcde':
        deque.appendleft(item)
    assert deque == 'edc'


def test_index_positive(deque):
    cache = mock.MagicMock()
    cache.__len__.return_value = 3
    cache.iterkeys.return_value = ['a', 'b', 'c']
    cache.__getitem__.side_effect = [KeyError, 101, 102]
    with mock.patch.object(deque, '_cache', cache):
        assert deque[0] == 101


def test_index_negative(deque):
    cache = mock.MagicMock()
    cache.__len__.return_value = 3
    cache.iterkeys.return_value = ['c', 'b', 'a']
    cache.__getitem__.side_effect = [KeyError, 101, 100]
    with mock.patch.object(deque, '_cache', cache):
        assert deque[-1] == 101


def test_index_out_of_range(deque):
    cache = mock.MagicMock()
    cache.__len__.return_value = 3
    cache.iterkeys.return_value = ['a', 'b', 'c']
    cache.__getitem__.side_effect = [KeyError] * 3
    with mock.patch.object(deque, '_cache', cache):
        with pytest.raises(IndexError):
            deque[0]


def test_iter_keyerror(deque):
    cache = mock.MagicMock()
    cache.iterkeys.return_value = ['a', 'b', 'c']
    cache.__getitem__.side_effect = [KeyError, 101, 102]
    with mock.patch.object(deque, '_cache', cache):
        assert list(iter(deque)) == [101, 102]


def test_reversed(deque):
    sequence = list('abcde')
    deque += sequence
    assert list(reversed(deque)) == list(reversed(sequence))


def test_reversed_keyerror(deque):
    cache = mock.MagicMock()
    cache.iterkeys.return_value = ['c', 'b', 'a']
    cache.__getitem__.side_effect = [KeyError, 101, 100]
    with mock.patch.object(deque, '_cache', cache):
        assert list(reversed(deque)) == [101, 100]


def test_state(deque):
    sequence = list('abcde')
    deque.extend(sequence)
    assert deque == sequence
    deque.maxlen = 3
    assert list(deque) == sequence[-3:]
    state = pickle.dumps(deque)
    values = pickle.loads(state)
    assert values == sequence[-3:]
    assert values.maxlen == 3


def test_compare(deque):
    assert not (deque == {})
    assert not (deque == [0])
    assert deque != [1]
    deque.append(0)
    assert deque <= [0]
    assert deque <= [1]


def test_indexerror_negative(deque):
    with pytest.raises(IndexError):
        deque[-1]


def test_indexerror(deque):
    with pytest.raises(IndexError):
        deque[0]


def test_repr():
    directory = tempfile.mkdtemp()
    deque = dc.Deque(directory=directory)
    assert repr(deque) == 'Deque(directory=%r)' % directory


def test_copy(deque):
    sequence = list('abcde')
    deque.extend(sequence)
    temp = deque.copy()
    assert deque == sequence
    assert temp == sequence


def test_count(deque):
    deque += 'abbcccddddeeeee'

    for index, value in enumerate('abcde', 1):
        assert deque.count(value) == index


def test_extend(deque):
    sequence = list('abcde')
    deque.extend(sequence)
    assert deque == sequence


def test_extendleft(deque):
    sequence = list('abcde')
    deque.extendleft(sequence)
    assert deque == list(reversed(sequence))


def test_pop(deque):
    sequence = list('abcde')
    deque.extend(sequence)

    while sequence:
        assert deque.pop() == sequence.pop()


def test_pop_indexerror(deque):
    with pytest.raises(IndexError):
        deque.pop()


def test_popleft(deque):
    sequence = list('abcde')
    deque.extend(sequence)

    while sequence:
        value = sequence[0]
        assert deque.popleft() == value
        del sequence[0]


def test_popleft_indexerror(deque):
    with pytest.raises(IndexError):
        deque.popleft()


def test_remove(deque):
    deque.extend('abaca')
    deque.remove('a')
    assert deque == 'baca'
    deque.remove('a')
    assert deque == 'bca'
    deque.remove('a')
    assert deque == 'bc'


def test_remove_valueerror(deque):
    with pytest.raises(ValueError):
        deque.remove(0)


def test_remove_keyerror(deque):
    cache = mock.MagicMock()
    cache.iterkeys.return_value = ['a', 'b', 'c']
    cache.__getitem__.side_effect = [KeyError, 100, 100]
    cache.__delitem__.side_effect = [KeyError, None]
    with mock.patch.object(deque, '_cache', cache):
        deque.remove(100)


def test_reverse(deque):
    deque += 'abcde'
    deque.reverse()
    assert deque == 'edcba'


def test_rotate_typeerror(deque):
    with pytest.raises(TypeError):
        deque.rotate(0.5)


def test_rotate(deque):
    deque.rotate(1)
    deque.rotate(-1)
    deque += 'abcde'
    deque.rotate(3)
    assert deque == 'cdeab'


def test_rotate_negative(deque):
    deque += 'abcde'
    deque.rotate(-2)
    assert deque == 'cdeab'


def test_rotate_indexerror(deque):
    deque += 'abc'

    cache = mock.MagicMock()
    cache.__len__.return_value = 3
    cache.pull.side_effect = [(None, ENOVAL)]

    with mock.patch.object(deque, '_cache', cache):
        deque.rotate(1)


def test_rotate_indexerror_negative(deque):
    deque += 'abc'

    cache = mock.MagicMock()
    cache.__len__.return_value = 3
    cache.pull.side_effect = [(None, ENOVAL)]

    with mock.patch.object(deque, '_cache', cache):
        deque.rotate(-1)


def test_peek(deque):
    value = b'x' * 100_000
    deque.append(value)
    assert len(deque) == 1
    assert deque.peek() == value
    assert len(deque) == 1
    assert deque.peek() == value
    assert len(deque) == 1


def test_takeover_committed(tmp_path):
    source = dc.Deque(directory=str(tmp_path / 'source'))
    source += ['a', 'b', 'c']

    report = dc.Deque.takeover(str(tmp_path / 'source'), str(tmp_path / 'target'))

    assert report.status == 'adopted'
    assert report.count == 3
    assert report.boundary == (500000000000000, 500000000000002)
    assert report.commit_point is not None
    assert report.verify()

    target = dc.Deque(directory=str(tmp_path / 'target'))
    assert list(target) == ['a', 'b', 'c']
    assert target.takeover_report.commit_point == report.commit_point


def test_takeover_blocked_does_not_copy(tmp_path):
    source = dc.Deque(directory=str(tmp_path / 'source'))
    source += [1, 2]

    raw = source.cache._con
    raw.execute('BEGIN IMMEDIATE')
    try:
        raw.execute(
            'INSERT INTO Cache(key, raw, value) VALUES(?, 1, ?)',
            (500000000000002, 3),
        )
        report = dc.Deque.takeover(
            str(tmp_path / 'source'), str(tmp_path / 'target')
        )
        assert report.status == 'blocked'
        assert report.count == 2
        assert report.boundary == (500000000000000, 500000000000001)
        assert not report.waiting
        assert not (tmp_path / 'target').exists()
    finally:
        raw.execute('ROLLBACK')
        raw.execute('DELETE FROM Cache WHERE key = ?', (500000000000002,))

    assert list(source) == [1, 2]


def test_takeover_wait_times_out(tmp_path):
    source = dc.Deque(directory=str(tmp_path / 'source'))
    source.append('a')

    raw = source.cache._con
    raw.execute('BEGIN IMMEDIATE')
    try:
        with pytest.raises(dc.TakeoverBusy) as info:
            dc.Deque.takeover(
                str(tmp_path / 'source'),
                str(tmp_path / 'target'),
                wait=True,
                timeout=0.05,
            )
    finally:
        raw.execute('ROLLBACK')

    assert info.value.report.status == 'blocked'
    assert info.value.report.waiting
    assert not (tmp_path / 'target').exists()


def test_takeover_aborted_transaction_is_not_delivered(tmp_path):
    source = dc.Deque(directory=str(tmp_path / 'source'))
    source.append('seed')
    directory = source.directory

    try:
        with source.cache.transact():
            source.cache.push('X' * 40_000, retry=True)
            raise RuntimeError('abort')
    except RuntimeError:
        pass

    values = [
        name
        for _, _, files in __import__('os').walk(directory)
        for name in files
        if name.endswith('.val')
    ]
    assert values  # orphaned value file remains after rollback

    report = dc.Deque.takeover(directory, str(tmp_path / 'target'))
    target = dc.Deque(directory=str(tmp_path / 'target'))

    assert report.status == 'adopted'
    assert report.count == 1
    assert report.files == 0
    assert list(target) == ['seed']
    assert report.verify()


def test_takeover_rejects_second_owner(tmp_path):
    source = dc.Deque(directory=str(tmp_path / 'source'))
    source += ['a']
    target = str(tmp_path / 'target')

    first = dc.Deque.takeover(str(tmp_path / 'source'), target)
    assert first.status == 'adopted'

    with pytest.raises(dc.TakeoverConflict):
        dc.Deque.takeover(str(tmp_path / 'source'), target)

    readback = dc.Deque.takeover(
        str(tmp_path / 'source'), target, claim=False
    )
    assert readback.commit_point == first.commit_point
    assert readback.verify()


def test_takeover_indexed_only_has_no_data(tmp_path):
    source = str(tmp_path / 'source')
    dc.Cache(source, eviction_policy='none').close()

    report = dc.Deque.takeover(source, str(tmp_path / 'target'))

    assert report.status == 'indexed'
    assert not report.has_data
    assert report.adopted
    assert report.count == 0
    assert report.boundary is None
    assert list(dc.Deque(directory=str(tmp_path / 'target'))) == []


def test_takeover_empty_source(tmp_path):
    report = dc.Deque.takeover(
        str(tmp_path / 'missing'), str(tmp_path / 'target')
    )
    assert report.status == 'empty'
    assert not report.adopted
    assert report.count == 0
