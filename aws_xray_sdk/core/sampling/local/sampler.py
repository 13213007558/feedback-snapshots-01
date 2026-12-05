import json
import logging
import pkgutil
import time
from random import Random

from .sampling_rule import SamplingRule
from ...exceptions.exceptions import InvalidSamplingManifestError

log = logging.getLogger(__name__)

# `.decode('utf-8')` needed for Python 3.4, 3.5.
local_sampling_rule = json.loads(pkgutil.get_data(__name__, 'sampling_rule.json').decode('utf-8'))

SUPPORTED_RULE_VERSION = (1, 2)


class LocalSampler:
    """
    The local sampler that holds either custom sampling rules
    or default sampling rules defined locally. The X-Ray recorder
    use it to calculate if this segment should be sampled or not
    when local rules are neccessary.
    """
    def __init__(self, rules=local_sampling_rule):
        """
        :param dict rules: a dict that defines custom sampling rules.
        An example configuration:
        {
            "version": 2,
            "rules": [
                {
                    "description": "Player moves.",
                    "host": "*",
                    "http_method": "*",
                    "url_path": "/api/move/*",
                    "fixed_target": 0,
                    "rate": 0.05
                }
            ],
            "default": {
                "fixed_target": 1,
                "rate": 0.1
            }
        }
        This example defines one custom rule and a default rule.
        The custom rule applies a five-percent sampling rate with no minimum
        number of requests to trace for paths under /api/move/. The default
        rule traces the first request each second and 10 percent of additional requests.
        The SDK applies custom rules in the order in which they are defined.
        If a request matches multiple custom rules, the SDK applies only the first rule.
        """
        self.load_local_rules(rules)
        self._random = Random()

        # Optional evidence sink (see aws_xray_sdk.core.evidence).
        self.evidence_sink = None

    def should_trace(self, sampling_req=None):
        """
        Return True if the sampler decide to sample based on input
        information and sampling rules. It will first check if any
        custom rule should be applied, if not it falls back to the
        default sampling rule.

        All optional arugments are extracted from incoming requests by
        X-Ray middleware to perform path based sampling.
        """
        decision, _evidence = self.should_trace_with_evidence(sampling_req)
        return decision

    def should_trace_with_evidence(self, sampling_req=None):
        """
        Same decision as :meth:`should_trace` plus a JSON-serializable
        evidence event identifying the matched local rule and the
        reservoir/rate mechanism behind the decision.
        """
        if sampling_req is None:
            rule = self._default_rule
            decision, detail = self._should_trace_detailed(rule)
            event = self._build_event(rule, default=True, index=-1,
                                      decision=decision, detail=detail)
            self._emit_evidence(event)
            return decision, event

        host = sampling_req.get('host', None)
        method = sampling_req.get('method', None)
        path = sampling_req.get('path', None)

        for index, rule in enumerate(self._rules):
            if rule.applies(host, method, path):
                decision, detail = self._should_trace_detailed(rule)
                event = self._build_event(rule, default=False, index=index,
                                          decision=decision, detail=detail)
                self._emit_evidence(event)
                return decision, event

        rule = self._default_rule
        decision, detail = self._should_trace_detailed(rule)
        event = self._build_event(rule, default=True, index=-1,
                                  decision=decision, detail=detail)
        self._emit_evidence(event)
        return decision, event

    def _build_event(self, rule, default, index, decision, detail):
        if default:
            label = 'Default'
        else:
            label = 'local-rule[%d]' % index
        return {
            'at': int(time.time()),
            'sampled': bool(decision),
            'decision_value': bool(decision),
            'decision_source': 'local_rules',
            'evaluated_rule_name': label,
            'adopted_rule_name': None,
            'rule_state': None,
            'matched_rule': {
                'label': label,
                'default': default,
                'fixed_target': rule.fixed_target,
                'rate': rule.rate,
                'host': rule.host,
                'method': rule.method,
                'path': rule.path,
                'reservoir_capacity': rule.reservoir.traces_per_sec,
                'reservoir_used_this_second': rule.reservoir.used_this_sec,
                'fingerprint': 'local:%s|fixed_target=%s|rate=%s|%s|%s|%s' % (
                    label, rule.fixed_target, rule.rate,
                    rule.host, rule.method, rule.path),
            },
            'local_rule': None,
            'fallback_reason': None,
            'sampling_detail': detail,
        }

    def _emit_evidence(self, event):
        sink = getattr(self, 'evidence_sink', None)
        if not callable(sink):
            return
        try:
            sink(event)
        except Exception:
            log.debug('local sampling evidence sink failed', exc_info=True)

    def load_local_rules(self, rules):
        version = rules.get('version', None)
        if version not in SUPPORTED_RULE_VERSION:
            raise InvalidSamplingManifestError('Manifest version: %s is not supported.', version)

        if 'default' not in rules:
            raise InvalidSamplingManifestError('A default rule must be provided.')

        self._default_rule = SamplingRule(rule_dict=rules['default'],
                                          version=version,
                                          default=True)

        self._rules = []
        if 'rules' in rules:
            for rule in rules['rules']:
                self._rules.append(SamplingRule(rule, version))

    def _should_trace(self, sampling_rule):
        decision, _detail = self._should_trace_detailed(sampling_rule)
        return decision

    def _should_trace_detailed(self, sampling_rule):
        if sampling_rule.reservoir.take():
            return True, {'mode': 'reservoir_take', 'rate': sampling_rule.rate,
                          'rate_roll': None}
        rate_roll = self._random.random()
        sampled = rate_roll < sampling_rule.rate
        return sampled, {'mode': 'fixed_rate', 'rate': sampling_rule.rate,
                         'rate_roll': rate_roll}
