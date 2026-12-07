Managed executor admission
==========================

Run the demo with::

    python examples/managed_executors/run_demo.py

The demo uses an in-memory data store and two managed consumers:

* ``archive`` may use the ``threadpool`` executor
* ``seal`` may use the ``async`` executor

It registers one managed schedule using the scheduler's task defaults, one with
an explicit override, and one whose shared task is reconfigured after
registration. A rejected task/executor combination is advanced and released,
but no job is written to the data store for it. The ordinary task configuration
path (``add_schedule`` / ``add_job``) is unaffected.
