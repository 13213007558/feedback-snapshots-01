import logging
from random import Random
import time
import threading

from .local.sampler import LocalSampler
from .rule_cache import RuleCache, TTL
from .rule_poller import RulePoller
from .target_poller import TargetPoller
from .connector import ServiceConnector
from .reservoir import ReservoirDecision
from aws_xray_sdk import global_sdk_config

log = logging.getLogger(__name__)


class DefaultSampler:
    """Making sampling decisions based on centralized sampling rules defined
    by X-Ray control plane APIs. It will fall back to local sampler if
    centralized sampling rules are not available.
    """
    def __init__(self):
        self._local_sampler = LocalSampler()
        self._cache = RuleCache()
        self._connector = ServiceConnector()
        self._rule_poller = RulePoller(self._cache, self._connector)
        self._target_poller = TargetPoller(self._cache,
                                           self._rule_poller, self._connector)

        self._xray_client = None
        self._random = Random()
        self._started = False
        self._origin = None
        self._lock = threading.Lock()

        # Optional sink receiving structured sampling-decision evidence
        # (see aws_xray_sdk.core.evidence). Defaults to None so the
        # sampler's behavior and overhead are unchanged.
        self.evidence_sink = None

    def start(self):
        """
        Start rule poller and target poller once X-Ray daemon address
        and context manager is in place.
        """
        if not global_sdk_config.sdk_enabled():
            return

        with self._lock:
            if not self._started:
                self._rule_poller.start()
                self._target_poller.start()
                self._started = True

    def should_trace(self, sampling_req=None):
        """
        Return the matched sampling rule name if the sampler finds one
        and decide to sample. If no sampling rule matched, it falls back
        to the local sampler's ``should_trace`` implementation.
        All optional arguments are extracted from incoming requests by
        X-Ray middleware to perform path based sampling.
        """
        decision, _evidence = self.should_trace_with_evidence(sampling_req)
        return decision

    def should_trace_with_evidence(self, sampling_req=None):
        """
        Same decision logic as :meth:`should_trace` but additionally returns
        a JSON-serializable evidence event describing the adopted decision,
        the remote rule-cache state, the matched rule snapshot and the
        fallback reason. The event is also pushed to ``self.evidence_sink``
        when one is installed (the optional evidence credential ledger).

        The raw return contract is unchanged: a rule name string for a
        sampled centralized decision, ``True`` for a sampled local decision,
        or a falsy value when not sampled.
        """
        if not global_sdk_config.sdk_enabled():
            event = {
                'at': int(time.time()),
                'sampled': False,
                'decision_value': False,
                'decision_source': 'sdk_disabled',
                'evaluated_rule_name': None,
                'adopted_rule_name': None,
                'rule_state': None,
                'matched_rule': None,
                'local_rule': None,
                'fallback_reason': 'sdk_disabled',
                'sampling_detail': None,
            }
            self._emit_evidence(event)
            return False, event

        if not self._started:
            self.start() # only front-end that actually uses the sampler spawns poller threads

        now = int(time.time())
        if sampling_req and not sampling_req.get('service_type', None):
            sampling_req['service_type'] = self._origin
        elif sampling_req is None:
            sampling_req = {'service_type': self._origin}

        cache_state = self._cache_snapshot(now)
        matched_rule = self._cache.get_matched_rule(sampling_req, now)
        if matched_rule:
            log.debug('Rule %s is selected to make a sampling decision.', matched_rule.name)
            decision, detail = self._process_matched_rule_detailed(matched_rule, now)
            event = {
                'at': now,
                'sampled': bool(decision),
                'decision_value': decision if isinstance(decision, str) else bool(decision),
                'decision_source': 'centralized_remote_rule',
                'evaluated_rule_name': matched_rule.name,
                'adopted_rule_name': decision if isinstance(decision, str) else None,
                'rule_state': cache_state,
                'matched_rule': self._remote_rule_snapshot(matched_rule),
                'local_rule': None,
                'fallback_reason': None,
                'sampling_detail': detail,
            }
            self._emit_evidence(event)
            return decision, event

        log.info('No effective centralized sampling rule match. Fallback to local rules.')
        local_decision, local_event = self._local_sampler.should_trace_with_evidence(sampling_req)
        event = {
            'at': now,
            'sampled': bool(local_decision),
            'decision_value': bool(local_decision),
            'decision_source': 'local_fallback',
            'evaluated_rule_name': (local_event.get('matched_rule') or {}).get('label'),
            'adopted_rule_name': None,
            'rule_state': cache_state,
            'matched_rule': None,
            'local_rule': local_event.get('matched_rule'),
            'fallback_reason': self._fallback_reason(cache_state),
            'sampling_detail': local_event.get('sampling_detail'),
        }
        self._emit_evidence(event)
        return local_decision, event

    def _emit_evidence(self, event):
        sink = getattr(self, 'evidence_sink', None)
        if not callable(sink):
            return
        try:
            sink(event)
        except Exception:
            # Evidence is observability only; it must never change the
            # sampling result or break the request path.
            log.debug('sampling evidence sink failed', exc_info=True)

    def _cache_snapshot(self, now):
        cache = self._cache
        last_updated = cache.last_updated
        if last_updated is None:
            status = 'unloaded'
        elif cache._is_expired(now):
            status = 'expired'
        else:
            status = 'fresh'
        return {
            'status': status,
            'now': now,
            'last_updated': last_updated,
            'age_seconds': (now - last_updated) if last_updated is not None else None,
            'ttl_seconds': TTL,
            'rule_count': len(cache.rules),
            'rule_names': [rule.name for rule in cache.rules],
        }

    @staticmethod
    def _fallback_reason(cache_state):
        if cache_state['status'] == 'unloaded':
            return 'remote_rules_unloaded'
        if cache_state['status'] == 'expired':
            return 'remote_rules_expired'
        return 'no_remote_rule_matched'

    @staticmethod
    def _remote_rule_snapshot(rule):
        return {
            'name': rule.name,
            'priority': rule.priority,
            'rate': rule.rate,
            'can_borrow': rule.can_borrow,
            'host': rule._host,
            'method': rule._method,
            'path': rule._path,
            'service': rule._service,
            'service_type': rule._service_type,
            'reservoir': {
                'quota': rule.reservoir.quota,
                'ttl': rule.reservoir.TTL,
            },
            'counters': {
                'request_count': rule.request_count,
                'borrow_count': rule.borrow_count,
                'sampled_count': rule.sampled_count,
            },
            'fingerprint': '%s|priority=%s|rate=%s|%s|%s|%s|%s|%s' % (
                rule.name, rule.priority, rule.rate,
                rule._host, rule._method, rule._path,
                rule._service, rule._service_type),
        }

    def load_local_rules(self, rules):
        """
        Load specified local rules to local fallback sampler.
        """
        self._local_sampler.load_local_rules(rules)

    def load_settings(self, daemon_config, context, origin=None):
        """
        The pollers have dependency on the context manager
        of the X-Ray recorder. They will respect the customer
        specified xray client to poll sampling rules/targets.
        Otherwise they falls back to use the same X-Ray daemon
        as the emitter.
        """
        self._connector.setup_xray_client(ip=daemon_config.tcp_ip,
                                          port=daemon_config.tcp_port,
                                          client=self.xray_client)

        self._connector.context = context
        self._origin = origin

    def _process_matched_rule(self, rule, now):
        decision, _detail = self._process_matched_rule_detailed(rule, now)
        return decision

    def _process_matched_rule_detailed(self, rule, now):
        # As long as a rule is matched we increment request counter.
        rule.increment_request_count()
        reservoir = rule.reservoir
        sample = True
        detail = {
            'reservoir_decision': None,
            'mode': None,
            'rate': rule.rate,
            'rate_roll': None,
        }
        # We check if we can borrow or take from reservoir first.
        decision = reservoir.borrow_or_take(now, rule.can_borrow)
        detail['reservoir_decision'] = decision.value if decision is not None else None
        if(decision == ReservoirDecision.BORROW):
            rule.increment_borrow_count()
            detail['mode'] = 'borrow_quota'
        elif (decision == ReservoirDecision.TAKE):
            rule.increment_sampled_count()
            detail['mode'] = 'take_quota'
        # Otherwise we compute based on fixed rate of this sampling rule.
        else:
            rate_roll = self._random.random()
            detail['rate_roll'] = rate_roll
            if rate_roll <= rule.rate:
                rule.increment_sampled_count()
                detail['mode'] = 'fixed_rate_sample'
            else:
                sample = False
                detail['mode'] = 'fixed_rate_drop'

        if sample:
            return rule.name, detail
        else:
            return False, detail

    @property
    def xray_client(self):
        return self._xray_client

    @xray_client.setter
    def xray_client(self, v):
        self._xray_client = v
