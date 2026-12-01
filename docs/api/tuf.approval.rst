Approval Gate
=============

The ``tuf.approval`` module implements the pre-deployment target approval
contract between the download/publishing service (python-tuf ``Updater``) and
the delivery/deployment service. An approval is bound to the target path, the
verified byte digest and the TUF trust view; ``ApprovalGate`` re-verifies all
of them on every deployment attempt using freshly refreshed metadata and a
fresh hash of the exact bytes to be delivered.

See ``examples/approval_workflow/README.md`` for a runnable two-release local
demonstration of delegated-role changes, same-name content changes and
post-approval cache replacement.

.. automodule:: tuf.approval
   :members:
   :undoc-members:
