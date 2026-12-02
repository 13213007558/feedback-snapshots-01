# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

"""Tests for optional candidate tracing in resolver.resolve().

The scenario is an internal asset registry that resolves relative names.
The resolver's search list expands one relative name into several
candidates.  Some candidates are negative-cached NXDOMAINs, another exists
and is a CNAME, and a later lookup for a type the canonical name does not
have must still query that candidate rather than being skipped by the
previous type's negative cache.
"""

import asyncio
import time
import unittest

import dns.asyncbackend
import dns.asyncresolver
import dns.message
import dns.name
import dns.nameserver
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.resolver

ALPHA = dns.name.from_text("alpha.example")
BETA = dns.name.from_text("beta.example")


def _add_rrset(message, section, name, rdtype, rdata_text, ttl=3600):
    rrset = message.get_rrset(
        section, name, dns.rdataclass.IN, rdtype, create=True
    )
    rrset.add(
        dns.rdata.from_text(dns.rdataclass.IN, rdtype, rdata_text), ttl
    )


def _negative(request, rcode=dns.rcode.NXDOMAIN, ttl=30):
    response = dns.message.make_response(request)
    response.set_rcode(rcode)
    _add_rrset(
        response,
        response.authority,
        dns.name.from_text("example."),
        dns.rdatatype.SOA,
        ". . 1 2 3 4 30",
        ttl,
    )
    return response


class LocalAnswerSource:
    """A local, deterministic answer source with request accounting."""

    def __init__(self):
        self.queries = []
        self.alpha_negative_ttl = 30

    def __call__(self, request):
        question = request.question[0]
        name = question.name
        rdtype = question.rdtype
        self.queries.append((name, rdtype))
        text = name.to_text()
        if text == "www.alpha.example.":
            # The first search suffix is a plain NXDOMAIN.
            return _negative(request, dns.rcode.NXDOMAIN, self.alpha_negative_ttl)
        if text == "www.beta.example.":
            # The second search suffix is an alias.  For A the response
            # carries the alias and the address, so it is a final answer.
            response = dns.message.make_response(request)
            _add_rrset(
                response,
                response.answer,
                name,
                dns.rdatatype.CNAME,
                "asset.beta.example.",
                600,
            )
            if rdtype == dns.rdatatype.A:
                _add_rrset(
                    response,
                    response.answer,
                    dns.name.from_text("asset.beta.example."),
                    dns.rdatatype.A,
                    "10.0.0.42",
                    600,
                )
            return response
        if text == "asset.beta.example.":
            if rdtype == dns.rdatatype.A:
                response = dns.message.make_response(request)
                _add_rrset(
                    response, response.answer, name, dns.rdatatype.A, "10.0.0.42", 600
                )
                return response
            # The name exists, but it has no AAAA.  This is a NOERROR/NODATA
            # response with a long negative TTL, and must not be confused
            # with the NXDOMAIN for the other candidate.
            return _negative(request, dns.rcode.NOERROR, 300)
        return _negative(request, dns.rcode.NXDOMAIN, self.alpha_negative_ttl)


class LocalNameserver(dns.nameserver.Nameserver):
    """In-process nameserver double that records every request it receives."""

    def __init__(self, source):
        super().__init__()
        self.source = source
        self.requests = []

    def kind(self):  # pragma: no cover - trivial
        return "Local"

    def is_always_max_size(self):
        return False

    def answer_nameserver(self):
        return "127.0.0.1"

    def answer_port(self):
        return 53

    def __str__(self):
        return "Local:127.0.0.1@53"

    def query(
        self,
        request,
        timeout,
        source,
        source_port,
        max_size,
        one_rr_per_rrset=False,
        ignore_trailing=False,
    ):
        self.requests.append((request.question[0].name, request.question[0].rdtype))
        return self.source(request)

    async def async_query(
        self,
        request,
        timeout,
        source,
        source_port,
        max_size,
        backend,
        one_rr_per_rrset=False,
        ignore_trailing=False,
    ):
        self.requests.append((request.question[0].name, request.question[0].rdtype))
        return self.source(request)


class FakeClock:
    """Patch ``time.time`` so cache expiration is driven deterministically."""

    def __init__(self, now):
        self.now = now
        self.real_time = time.time

    def __enter__(self):
        time.time = lambda: self.now
        return self

    def __exit__(self, *args):
        time.time = self.real_time
        return False

    def advance(self, seconds):
        self.now += seconds


def make_resolver(source, clock_now=1000.0):
    resolver = dns.resolver.Resolver(configure=False)
    resolver.search = [ALPHA, BETA]
    resolver.nameservers = [LocalNameserver(source)]
    resolver.cache = dns.resolver.Cache()
    resolver.timeout = 1.0
    resolver.lifetime = 3.0
    return resolver


def make_async_resolver(source):
    resolver = dns.asyncresolver.Resolver(configure=False)
    resolver.search = [ALPHA, BETA]
    resolver.nameservers = [LocalNameserver(source)]
    resolver.cache = dns.resolver.Cache()
    resolver.timeout = 1.0
    resolver.lifetime = 3.0
    return resolver


def reasons(result):
    return [
        (candidate.qname, candidate.reason.name)
        for candidate in result.trace
    ]


class TraceAcceptanceTests(unittest.TestCase):
    def test_trace_first_lookup_answers_via_alias(self):
        source = LocalAnswerSource()
        resolver = make_resolver(source)
        with FakeClock(1000.0):
            result = resolver.resolve("www", "A", search=True, trace=True)
        self.assertIsInstance(result, dns.resolver.ResolutionResult)
        self.assertTrue(result.ok)
        self.assertEqual(
            result.answer.canonical_name, dns.name.from_text("asset.beta.example.")
        )
        self.assertIsNone(result.exception)
        self.assertEqual(
            reasons(result),
            [
                (dns.name.from_text("www.alpha.example."), "NXDOMAIN"),
                (dns.name.from_text("www.beta.example."), "ANSWER"),
                (dns.name.from_text("www."), "STOPPED"),
            ],
        )
        # Exactly the two candidates before the answer were sent, in order.
        self.assertEqual(
            resolver.nameservers[0].requests,
            [
                (dns.name.from_text("www.alpha.example."), dns.rdatatype.A),
                (dns.name.from_text("www.beta.example."), dns.rdatatype.A),
            ],
        )
        for candidate in result.trace:
            self.assertEqual(candidate.rdtype, dns.rdatatype.A)
            self.assertEqual(candidate.rdclass, dns.rdataclass.IN)
            if candidate.reason == dns.resolver.CandidateReason.ANSWER:
                self.assertTrue(candidate.queried)
                self.assertFalse(candidate.cached)
                self.assertEqual(
                    candidate.canonical_name,
                    dns.name.from_text("asset.beta.example."),
                )
            elif candidate.reason == dns.resolver.CandidateReason.NXDOMAIN:
                self.assertTrue(candidate.queried)
                self.assertEqual(candidate.canonical_name, candidate.qname)
            else:
                self.assertFalse(candidate.queried)

    def test_trace_second_type_skips_cached_nxdomain_but_queries_nodata(self):
        source = LocalAnswerSource()
        resolver = make_resolver(source)
        with FakeClock(1000.0) as clock:
            first = resolver.resolve("www", "A", search=True, trace=True)
            self.assertTrue(first.ok)
            resolver.nameservers[0].requests.clear()

            second = resolver.resolve("www", "AAAA", search=True, trace=True)
            self.assertFalse(second.ok)
            self.assertIsInstance(second.exception, dns.resolver.NoAnswer)
            self.assertEqual(
                reasons(second),
                [
                    (dns.name.from_text("www.alpha.example."), "NXDOMAIN_CACHE"),
                    (dns.name.from_text("www.beta.example."), "NO_ANSWER"),
                    (dns.name.from_text("www."), "STOPPED"),
                ],
            )
            alpha, beta, _ = second.trace
            # The NXDOMAIN cached for A skipped the first candidate for
            # AAAA, and no request was sent for it.
            self.assertFalse(alpha.queried)
            self.assertTrue(alpha.cached)
            self.assertEqual(alpha.response.rcode(), dns.rcode.NXDOMAIN)
            # The second candidate exists but lacks AAAA, so it was a real
            # request, not a negative-cache skip.
            self.assertTrue(beta.queried)
            self.assertFalse(beta.cached)
            self.assertEqual(
                beta.canonical_name, dns.name.from_text("asset.beta.example.")
            )
            self.assertEqual(
                resolver.nameservers[0].requests,
                [(dns.name.from_text("www.beta.example."), dns.rdatatype.AAAA)],
            )

            # Expire only the short NXDOMAIN negative cache entry.
            clock.advance(301)
            resolver.nameservers[0].requests.clear()
            third = resolver.resolve("www", "A", search=True, trace=True)
            self.assertTrue(third.ok)
            self.assertEqual(
                reasons(third),
                [
                    (dns.name.from_text("www.alpha.example."), "NXDOMAIN"),
                    (dns.name.from_text("www.beta.example."), "CACHE"),
                    (dns.name.from_text("www."), "STOPPED"),
                ],
            )
            self.assertTrue(third.trace[0].queried)
            self.assertTrue(third.trace[1].cached)
            self.assertFalse(third.trace[1].queried)
            # Only the expired candidate was requested again.
            self.assertEqual(
                resolver.nameservers[0].requests,
                [(dns.name.from_text("www.alpha.example."), dns.rdatatype.A)],
            )
            self.assertEqual(
                third.answer.canonical_name,
                dns.name.from_text("asset.beta.example."),
            )

    def test_trace_without_search_one_candidate(self):
        source = LocalAnswerSource()
        resolver = make_resolver(source)
        with FakeClock(1000.0):
            result = resolver.resolve("www", "A", search=False, trace=True)
        # The absolute "www." is the only candidate and it is NXDOMAIN.
        self.assertFalse(result.ok)
        self.assertIsInstance(result.exception, dns.resolver.NXDOMAIN)
        self.assertEqual(
            reasons(result), [(dns.name.from_text("www."), "NXDOMAIN")]
        )
        self.assertEqual(result.qnames, [dns.name.from_text("www.")])
        self.assertEqual(
            resolver.nameservers[0].requests,
            [(dns.name.from_text("www."), dns.rdatatype.A)],
        )

    def test_plain_resolve_unchanged(self):
        source = LocalAnswerSource()
        resolver = make_resolver(source)
        with FakeClock(1000.0):
            answer = resolver.resolve("www", "A", search=True)
            self.assertEqual(
                answer.canonical_name, dns.name.from_text("asset.beta.example.")
            )
            with self.assertRaises(dns.resolver.NoAnswer):
                resolver.resolve("www", "AAAA", search=True)

    def test_trace_raise_for_status(self):
        source = LocalAnswerSource()
        resolver = make_resolver(source)
        with FakeClock(1000.0):
            result = resolver.resolve("www", "AAAA", search=True, trace=True)
        with self.assertRaises(dns.resolver.NoAnswer):
            result.raise_for_status()

    def test_trace_unknown_cached_adapter_still_works(self):
        # A caller-supplied cache adapter that only understands the ordinary
        # cache protocol keeps working; tracing does not replace it.
        source = LocalAnswerSource()
        resolver = make_resolver(source)
        adapter = resolver.cache

        class RecordingCache:
            def __init__(self, wrapped):
                self.wrapped = wrapped
                self.gets = []
                self.puts = []

            def get(self, key):
                self.gets.append(key)
                return self.wrapped.get(key)

            def put(self, key, value):
                self.puts.append(key)
                self.wrapped.put(key, value)

        resolver.cache = RecordingCache(adapter)
        with FakeClock(1000.0):
            resolver.resolve("www", "A", search=True, trace=True)
            result = resolver.resolve("www", "AAAA", search=True, trace=True)
        self.assertEqual(
            reasons(result),
            [
                (dns.name.from_text("www.alpha.example."), "NXDOMAIN_CACHE"),
                (dns.name.from_text("www.beta.example."), "NO_ANSWER"),
                (dns.name.from_text("www."), "STOPPED"),
            ],
        )
        # The adapter saw the same keys the resolver would have used.
        self.assertIn(
            (dns.name.from_text("www.alpha.example."), dns.rdatatype.ANY,
             dns.rdataclass.IN),
            resolver.cache.puts,
        )


class AsyncTraceAcceptanceTests(unittest.TestCase):
    def run_async(self, coro):
        return asyncio.run(coro)

    def test_async_trace_matches_sync(self):
        source = LocalAnswerSource()
        resolver = make_async_resolver(source)

        async def run():
            dns.asyncbackend.set_default_backend("asyncio")
            with FakeClock(1000.0) as clock:
                first = await resolver.resolve("www", "A", search=True, trace=True)
                self.assertTrue(first.ok)
                self.assertEqual(
                    first.answer.canonical_name,
                    dns.name.from_text("asset.beta.example."),
                )
                self.assertEqual(
                    reasons(first),
                    [
                        (dns.name.from_text("www.alpha.example."), "NXDOMAIN"),
                        (dns.name.from_text("www.beta.example."), "ANSWER"),
                        (dns.name.from_text("www."), "STOPPED"),
                    ],
                )
                resolver.nameservers[0].requests.clear()

                second = await resolver.resolve("www", "AAAA", search=True, trace=True)
                self.assertFalse(second.ok)
                self.assertIsInstance(second.exception, dns.resolver.NoAnswer)
                self.assertEqual(
                    reasons(second),
                    [
                        (dns.name.from_text("www.alpha.example."), "NXDOMAIN_CACHE"),
                        (dns.name.from_text("www.beta.example."), "NO_ANSWER"),
                        (dns.name.from_text("www."), "STOPPED"),
                    ],
                )
                self.assertEqual(
                    resolver.nameservers[0].requests,
                    [(dns.name.from_text("www.beta.example."), dns.rdatatype.AAAA)],
                )

                clock.advance(301)
                resolver.nameservers[0].requests.clear()
                third = await resolver.resolve("www", "A", search=True, trace=True)
                self.assertTrue(third.ok)
                self.assertEqual(
                    reasons(third),
                    [
                        (dns.name.from_text("www.alpha.example."), "NXDOMAIN"),
                        (dns.name.from_text("www.beta.example."), "CACHE"),
                        (dns.name.from_text("www."), "STOPPED"),
                    ],
                )
                self.assertEqual(
                    resolver.nameservers[0].requests,
                    [(dns.name.from_text("www.alpha.example."), dns.rdatatype.A)],
                )

        self.run_async(run())

    def test_async_plain_resolve_unchanged(self):
        source = LocalAnswerSource()
        resolver = make_async_resolver(source)

        async def run():
            dns.asyncbackend.set_default_backend("asyncio")
            with FakeClock(1000.0):
                answer = await resolver.resolve("www", "A", search=True)
                self.assertEqual(
                    answer.canonical_name, dns.name.from_text("asset.beta.example.")
                )
                with self.assertRaises(dns.resolver.NoAnswer):
                    await resolver.resolve("www", "AAAA", search=True)

        self.run_async(run())
