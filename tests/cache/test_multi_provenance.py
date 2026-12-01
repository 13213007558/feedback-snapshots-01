from dogpile.cache import exception
from dogpile.cache import make_region
from dogpile.cache.api import CacheBackend
from dogpile.cache.api import NO_VALUE
from dogpile.testing import assert_raises_message
from dogpile.testing import eq_
from dogpile.testing import is_


class RecordingMemoryBackend(CacheBackend):
    """Memory backend which records every call it receives."""

    def __init__(self, arguments):
        self._cache = arguments.get("cache_dict", {})
        self.calls = []

    def get(self, key):
        self.calls.append(("get", key))
        return self._cache.get(key, NO_VALUE)

    def get_multi(self, keys):
        keys = list(keys)
        self.calls.append(("get_multi", list(keys)))
        return [self._cache.get(key, NO_VALUE) for key in keys]

    def set(self, key, value):
        self.calls.append(("set", key))
        self._cache[key] = value

    def set_multi(self, mapping):
        self.calls.append(("set_multi", list(mapping)))
        for key, value in mapping.items():
            self._cache[key] = value

    def delete(self, key):
        self.calls.append(("delete", key))
        self._cache.pop(key, None)

    def delete_multi(self, keys):
        keys = list(keys)
        self.calls.append(("delete_multi", list(keys)))
        for key in keys:
            self._cache.pop(key, None)

    def call_names(self):
        return [name for name, arg in self.calls]


def alias_mangler(key):
    # "A" and "a" are different business spellings of the same physical
    # cache item; whitespace is ignored as well.
    return key.strip().lower()


class MultiProvenanceTest:
    def _region(self, key_mangler=alias_mangler):
        region = make_region(key_mangler=key_mangler)
        region.configure(
            "dogpile.cache.memory", arguments={"cache_dict": {}}
        )
        backend = RecordingMemoryBackend(
            {"cache_dict": region.backend._cache}
        )
        region.backend = backend
        return region, backend

    @staticmethod
    def _raise(error):
        raise error

    def _creator_factory(self):
        calls = []

        def creator(*keys):
            calls.append(list(keys))
            return ["value for %s" % key for key in keys]

        return creator, calls

    def test_duplicate_and_alias_share_single_read_and_generation(self):
        region, backend = self._region()

        # "A", "a" and " A " all mangle to "a"; "B" is independent.
        keys = ["A", "a", " A ", "B", "A"]
        creator, creator_calls = self._creator_factory()

        diagnostics = region.get_or_create_multi_with_diagnostics(
            keys, creator
        )

        eq_(len(diagnostics.results), 5)
        eq_(len(diagnostics.provenance), 5)
        eq_(
            diagnostics.results,
            [
                "value for  A ",
                "value for  A ",
                "value for  A ",
                "value for B",
                "value for  A ",
            ],
        )

        eq_(backend.call_names(), ["get_multi", "set_multi"])
        eq_(backend.calls[0][1], ["a", "b"])
        eq_(backend.calls[1][1], ["a", "b"])

        # one creator call only, for the two physical keys; the creator
        # receives logical keys so that decorators can map them back.
        eq_(creator_calls, [[" A ", "B"]])
        eq_(list(diagnostics.created_keys), ["a", "b"])

        eq_(diagnostics.backend_reads, 1)
        eq_(diagnostics.backend_writes, 1)
        eq_(diagnostics.cache_hits, 0)
        eq_(diagnostics.failed_keys, [])
        is_(diagnostics.creator_error, None)

        # Every position for a physical key shares one source id.
        eq_(diagnostics.shared_positions(), [[0, 1, 2, 4]])

        sources = diagnostics.positions_by_source()
        eq_(sources[0], [0, 1, 2, 4])
        eq_(sources[1], [3])

        for index, expected_key in enumerate(keys):
            eq_(diagnostics.provenance[index].requested_key, expected_key)
        eq_(diagnostics.provenance[0].mangled_key, "a")
        eq_(diagnostics.provenance[3].mangled_key, "b")
        for item in diagnostics.provenance:
            eq_(item.origin, "created")
            is_(item.cached, True)

    def test_existing_values_and_fill_in_same_batch(self):
        region, backend = self._region()

        # Only "a" exists; "B"/"b" must be filled in during this batch.
        region.set("A", "new A")
        eq_(backend.call_names(), ["set"])

        creator, creator_calls = self._creator_factory()
        diagnostics = region.get_or_create_multi_with_diagnostics(
            ["a", "B", "b"], creator
        )

        # "a" is cached; "B"/"b" share a missing physical key.
        eq_(backend.call_names(), ["set", "get_multi", "set_multi"])
        eq_(backend.calls[1][1], ["a", "b"])
        eq_(creator_calls, [["B"]])

        eq_(
            diagnostics.results,
            [
                "new A",
                "value for B",
                "value for B",
            ],
        )
        eq_(diagnostics.provenance[0].origin, "cache")
        eq_(diagnostics.provenance[1].origin, "created")
        eq_(diagnostics.provenance[2].origin, "created")
        eq_(
            diagnostics.provenance[1].source_id,
            diagnostics.provenance[2].source_id,
        )
        eq_(diagnostics.backend_reads, 1)
        eq_(diagnostics.backend_writes, 1)
        eq_(diagnostics.cache_hits, 1)
        eq_(diagnostics.shared_positions(), [[1, 2]])

    def test_all_success_reports_reads_writes_hits_and_sources(self):
        region, backend = self._region()

        # "a" and "a" are the same logical key; "A" aliases it; "B"/"b"
        # alias each other but are otherwise missing.
        region.set("a", "cached a")
        creator, creator_calls = self._creator_factory()

        diagnostics = region.get_or_create_multi_with_diagnostics(
            ["a", "a", "A", "B", "b"], creator
        )

        eq_(
            diagnostics.results,
            ["cached a", "cached a", "cached a", "value for B", "value for B"],
        )
        eq_(creator_calls, [["B"]])
        eq_(backend.call_names(), ["set", "get_multi", "set_multi"])
        eq_(backend.calls[1][1], ["a", "b"])
        eq_(backend.calls[2][1], ["b"])

        eq_(diagnostics.backend_reads, 1)
        eq_(diagnostics.backend_writes, 1)
        eq_(diagnostics.cache_hits, 1)
        eq_(diagnostics.created_keys, ["b"])
        eq_(diagnostics.failed_keys, [])
        eq_(diagnostics.shared_positions(), [[0, 1, 2], [3, 4]])
        for position in diagnostics.provenance:
            is_(position.cached, True)
        eq_(diagnostics.provenance[0].origin, "cache")
        eq_(diagnostics.provenance[3].origin, "created")

    def test_creator_failure_mid_batch(self):
        region, backend = self._region()

        # Start with "a" present so it can still be served on failure.
        region.set("A", "cached a")
        eq_(backend.call_names(), ["set"])

        def creator(*keys):
            raise RuntimeError("generation failed for %s" % (keys,))

        diagnostics = region.get_or_create_multi_with_diagnostics(
            ["a", "B", "b", "C"], creator
        )

        eq_(backend.call_names(), ["set", "get_multi"])
        # no write happened, as nothing was generated
        eq_(backend.call_names().count("set_multi"), 0)

        eq_(
            diagnostics.results,
            ["cached a", NO_VALUE, NO_VALUE, NO_VALUE],
        )
        eq_(diagnostics.provenance[0].origin, "cache")
        is_(diagnostics.provenance[0].cached, True)
        for index in (1, 2, 3):
            is_(diagnostics.provenance[index].origin, "failed")
            is_(diagnostics.provenance[index].failed, True)
        eq_(diagnostics.failed_keys, ["b", "c"])
        eq_(diagnostics.created_keys, [])
        eq_(diagnostics.backend_reads, 1)
        eq_(diagnostics.backend_writes, 0)
        eq_(diagnostics.cache_hits, 1)
        eq_(type(diagnostics.creator_error), RuntimeError)
        assert_raises_message(
            RuntimeError,
            "generation failed",
            lambda: self._raise(diagnostics.creator_error),
        )

    def test_creator_failure_legacy_raises(self):
        region, backend = self._region()
        region.set("A", "cached a")

        def creator(*keys):
            raise RuntimeError("boom")

        assert_raises_message(
            RuntimeError,
            "boom",
            region.get_or_create_multi,
            ["a", "B"],
            creator,
        )

    def test_short_creator_result_is_an_error(self):
        region, backend = self._region()

        def creator(*keys):
            return ["only one"]

        assert_raises_message(
            exception.MultiKeyCreationError,
            "returned 1 value\\(s\\) for 2 key\\(s\\)",
            region.get_or_create_multi,
            ["A", "B"],
            creator,
        )
        # nothing was cached from the incomplete result
        eq_(backend.call_names(), ["get_multi"])

    def test_plain_interface_still_returns_positional_list(self):
        region, backend = self._region()
        creator, creator_calls = self._creator_factory()

        result = region.get_or_create_multi(["A", "a", "B"], creator)
        assert isinstance(result, list)
        eq_(result, ["value for A", "value for A", "value for B"])
        eq_(creator_calls, [["A", "B"]])
        eq_(backend.call_names(), ["get_multi", "set_multi"])

    def test_plain_interface_no_mangler_duplicate_keys(self):
        region, backend = self._region(key_mangler=None)
        creator, creator_calls = self._creator_factory()
        result = region.get_or_create_multi(["x", "x"], creator)
        eq_(result, ["value for x", "value for x"])
        eq_(creator_calls, [["x"]])

    def test_decorator_alias_duplicates_keep_output_positions(self):
        region, backend = self._region()

        calls = []

        @region.cache_multi_on_arguments()
        def generate(*keys):
            calls.append(list(keys))
            return ["generated %s" % key for key in keys]

        # The default key generator uses the string form of each argument,
        # so "A" and "a" produce distinct logical keys which the region
        # mangler then collapses to one physical key.
        diagnostics = generate.get_with_diagnostics("A", "a", "B")

        eq_(len(diagnostics.results), 3)
        eq_(len(diagnostics.provenance), 3)
        eq_(
            diagnostics.results,
            ["generated A", "generated A", "generated B"],
        )
        # one physical generation for the aliased pair; the wrapped
        # function is invoked once for each unique physical key.
        eq_(calls, [["A", "B"]])
        eq_(diagnostics.shared_positions(), [[0, 1]])
        eq_(diagnostics.backend_reads, 1)
        eq_(diagnostics.backend_writes, 1)
