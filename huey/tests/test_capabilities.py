import shutil
import tempfile

from huey import Capability
from huey import FileHuey
from huey import signals
from huey.exceptions import CapabilityDenied
from huey.tests.base import BaseTestCase
from huey.utils import Error


class CapabilityChainTestCase(BaseTestCase):
    """Scoped capabilities for successor steps in approved work chains."""

    def drain(self, huey=None):
        huey = huey or self.huey
        executed = []
        while True:
            task = huey.dequeue()
            if task is None:
                break
            executed.append(task)
            huey.execute(task)
        return executed

    def wire_recorders(self, huey=None):
        huey = huey or self.huey
        records = []
        denials = []
        completed = []

        def on_denied(signal_name, task, exc):
            denials.append({
                'name': type(task).__name__,
                'identifier': huey.task_identifier(task),
                'id': task.id,
                'args': task.args,
                'chain': [c.chain for c in task.capabilities],
                'exc': exc,
            })

        def on_complete(signal_name, task):
            completed.append({
                'name': type(task).__name__,
                'identifier': huey.task_identifier(task),
                'args': task.args,
                'id': task.id,
                'capabilities': tuple(task.capabilities),
            })

        huey.signal(signals.SIGNAL_CAPABILITY_DENIED)(on_denied)
        huey.signal(signals.SIGNAL_COMPLETE)(on_complete)
        return records, denials, completed

    def test_approval_reaches_only_the_correct_successor(self):
        records, denials, completed = self.wire_recorders()

        @self.huey.task(required_capability='chain.approve')
        def protected_step(chain_id):
            records.append(('protected', chain_id))
            return 'approved-%s' % chain_id

        @self.huey.task()
        def chain_root(chain_id):
            records.append(('root', chain_id))
            # The successor is scheduled the ordinary way, from inside the
            # completed root task.
            protected_step(chain_id)

        protected_id = self.huey.task_identifier(protected_step)

        # Chain A: submission-time registration of the approval for the
        # explicit successor identity.
        head_a = chain_root.s('A')
        self.huey.enqueue(
            head_a,
            capabilities=[Capability(action='chain.approve',
                                     target=protected_id, chain='A')])

        # Chain B: an ordinary work chain with no registered approval.
        self.huey.enqueue(chain_root.s('B'))

        # A standalone enqueue of the very same function / registry name.
        protected_step('IND')

        self.drain()

        # Only the approved chain's successor step actually ran.
        self.assertEqual(records, [
            ('root', 'A'),
            ('root', 'B'),
            ('protected', 'A'),
        ])

        # The ordinary chain successor and the independent same-name task are
        # both rejected, each with a clear capability reason.
        self.assertEqual(len(denials), 2)
        for denial in denials:
            self.assertEqual(denial['identifier'], protected_id)
            self.assertIsInstance(denial['exc'], CapabilityDenied)
            self.assertEqual(denial['exc'].action, 'chain.approve')
        denied_args = sorted(d['args'][0] for d in denials)
        self.assertEqual(denied_args, ['B', 'IND'])
        self.assertIn('denied', str(denials[0]['exc']))

        # The approved successor stored its result under its own task id.
        approved = [c for c in completed if c['name'] == 'protected_step']
        self.assertEqual(len(approved), 1)
        self.assertEqual(approved[0]['args'], ('A',))
        self.assertEqual(
            self.huey.result(approved[0]['id'], blocking=False), 'approved-A')

        # Denials were also persisted as error results with a clear reason.
        for denial in denials:
            raw = self.huey.storage.peek_data(denial['id'])
            self.assertIsNot(raw, None)
            error = self.huey.serializer.deserialize(raw)
            self.assertIsInstance(error, Error)
            self.assertIn('CapabilityDenied', error.metadata['error'])
            self.assertIn('chain.approve', error.metadata['error'])

        # The remaining queue is fully drained and holds no orphan messages.
        self.assertEqual(self.huey.pending_count(), 0)
        self.assertEqual(self.huey.pending(), [])

        # The chain boundary context is reset after execution.
        from huey.capabilities import active_capabilities
        self.assertEqual(active_capabilities(), ())

    def test_capabilities_survive_serialization_and_reread(self):
        records = []

        @self.huey.task(required_capability='chain.approve')
        def protected_step(chain_id):
            records.append(('protected', chain_id))
            return chain_id

        task = protected_step.s('REPLAY')
        task.grant(action='chain.approve', chain='REPLAY')

        message = self.huey._registry.create_message(task)
        self.assertEqual(message.capabilities, task.capabilities)

        data = self.huey.serialize_task(task)
        reread = self.huey.deserialize_task(data)

        self.assertEqual(reread.capabilities, task.capabilities)
        self.assertEqual(reread.required_capability, 'chain.approve')
        self.assertEqual(reread.args, ('REPLAY',))

        # Executing the re-read task still honours the same boundary.
        self.huey.execute(reread)
        self.assertEqual(records, [('protected', 'REPLAY')])

        # A re-read task without the grant is rejected.
        bare = self.huey.deserialize_task(
            self.huey.serialize_task(protected_step.s('NO-GRANT')))
        denials = []
        self.huey.signal(signals.SIGNAL_CAPABILITY_DENIED)(
            lambda sig, t, exc: denials.append(exc))
        self.huey.execute(bare)
        self.assertEqual(len(denials), 1)
        self.assertIsInstance(denials[0], CapabilityDenied)
        self.assertEqual(records, [('protected', 'REPLAY')])

    def test_legacy_message_defaults_have_no_capabilities(self):
        from huey.registry import Message
        message = Message('id', 'mod.Task', None, 0, 0, None, (), {},
                          None, None, None, None, None, None, None)
        self.assertIsNone(message.capabilities)

    def test_pipeline_successor_grant_registered_explicitly(self):
        records, denials, completed = self.wire_recorders()

        @self.huey.task()
        def chain_root(chain_id):
            records.append(('root', chain_id))
            return chain_id

        @self.huey.task(required_capability='chain.approve')
        def protected_step(chain_id):
            records.append(('protected', chain_id))
            return chain_id

        # Approved pipeline: the grant is registered directly on the explicit
        # successor step while building the chain.
        approved_successor = protected_step.s().grant(
            action='chain.approve', chain='P')
        approved_chain = chain_root.s('P').then(approved_successor)
        self.huey.enqueue(approved_chain)

        # Ordinary pipeline: the same successor function without a grant.
        ordinary_chain = chain_root.s('Q').then(protected_step.s())
        self.huey.enqueue(ordinary_chain)

        self.drain()

        # Both chain heads are dequeued first (FIFO); their successors are
        # appended afterwards, so the approved P successor runs before the
        # Q successor is rejected.
        self.assertEqual(records, [
            ('root', 'P'),
            ('root', 'Q'),
            ('protected', 'P'),
        ])
        self.assertEqual(len(denials), 1)
        self.assertEqual(denials[0]['args'], ('Q',))
        self.assertEqual(self.huey.pending_count(), 0)

    def test_policy_registration_without_decorator(self):
        records, denials, _ = self.wire_recorders()

        @self.huey.task()
        def guarded_step(value):
            records.append(('guarded', value))
            return value

        self.huey.require_capability(guarded_step, 'admin.write')

        granted = guarded_step.s('yes').grant(action='admin.write')
        self.huey.enqueue(granted)
        self.huey.enqueue(guarded_step.s('no'))

        self.drain()

        self.assertEqual(records, [('guarded', 'yes')])
        self.assertEqual(len(denials), 1)
        self.assertEqual(denials[0]['exc'].action, 'admin.write')
        self.assertEqual(self.huey.pending_count(), 0)

    def test_denial_is_terminal_even_with_retries(self):
        _, denials, _ = self.wire_recorders()

        @self.huey.task(retries=3, required_capability='chain.approve')
        def protected_step():
            raise AssertionError('protected step must not run without grant')

        self.huey.enqueue(protected_step.s())
        self.drain()

        self.assertEqual(len(denials), 1)
        self.assertEqual(self.huey.pending_count(), 0)
        self.assertEqual(self.huey.scheduled_count(), 0)

    def test_ordinary_tasks_are_unaffected(self):
        records = []

        @self.huey.task()
        def ordinary_step(value):
            records.append(value)
            return value

        self.huey.enqueue(ordinary_step.s('one'))
        # Carrying an unrelated capability does not change ordinary execution.
        self.huey.enqueue(ordinary_step.s('two').grant(action='unrelated'))
        self.drain()
        self.assertEqual(records, ['one', 'two'])

    def test_file_storage_persisted_successor_rebuild(self):
        tmpdir = tempfile.mkdtemp(prefix='huey-capability-')
        self.addCleanup(shutil.rmtree, tmpdir, True)

        producer = FileHuey('cap-chain-file', path=tmpdir, utc=False)
        records = []
        denials = []
        producer.signal(signals.SIGNAL_CAPABILITY_DENIED)(
            lambda sig, task, exc: denials.append(exc))

        @producer.task(required_capability='chain.approve')
        def protected_step(chain_id):
            records.append(('protected', chain_id))
            return chain_id

        @producer.task()
        def chain_root(chain_id):
            records.append(('root', chain_id))
            protected_step(chain_id)

        protected_id = producer.task_identifier(protected_step)
        producer.enqueue(
            chain_root.s('F'),
            capabilities=[Capability(action='chain.approve',
                                     target=protected_id, chain='F')])
        producer.enqueue(chain_root.s('G'))

        # Simulate a worker restart: a fresh Huey reading the same on-disk
        # queue, with the task classes registered as in a real worker process.
        worker = FileHuey('cap-chain-file', path=tmpdir, utc=False)
        worker._registry.register(chain_root.task_class)
        worker._registry.register(protected_step.task_class)
        worker.signal(signals.SIGNAL_CAPABILITY_DENIED)(
            lambda sig, task, exc: denials.append(exc))

        while True:
            task = worker.dequeue()
            if task is None:
                break
            worker.execute(task)

        # FileStorage orders by millisecond filename; the successor written
        # while draining chain F can sort ahead of the second pre-submitted
        # head, so compare the set of observed steps rather than the order.
        self.assertEqual(sorted(records), sorted([
            ('root', 'F'), ('root', 'G'), ('protected', 'F')]))
        self.assertNotIn(('protected', 'G'), records)
        self.assertEqual(len(denials), 1)
        self.assertEqual(denials[0].action, 'chain.approve')
        self.assertEqual(worker.pending_count(), 0)


if __name__ == '__main__':
    import unittest
    unittest.main()
