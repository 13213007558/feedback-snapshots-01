Added the ``TaskGroupDiagnostics`` diagnostic view, enabled by passing a collector
instance to ``create_task_group()``, which records how each task in a group and its
nested groups terminated, distinguishing original failures, cancelled tasks and
failures raised while reacting to cancellation during exit cleanup
