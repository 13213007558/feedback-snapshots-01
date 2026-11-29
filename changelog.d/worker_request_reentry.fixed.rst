Fixed worker threads being able to start new business calls in the event loop after the
request that started them was cancelled; cleanup can still be performed via
``from_thread.run_cleanup()`` and ``from_thread.run_sync_cleanup()``
