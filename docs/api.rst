===============================
 ``transaction`` API Reference
===============================

Interfaces
==========

.. module::  transaction.interfaces

.. autointerface:: ITransactionManager

.. autointerface:: ITransaction

.. autointerface:: IDataManager

.. autointerface:: ISavepointDataManager

.. autointerface:: IRetryDataManager

.. autointerface:: IDataManagerSavepoint

.. autointerface:: ISavepoint

.. autointerface:: ISynchronizer

Exceptions
----------

.. autoclass:: TransactionError

.. autoclass:: TransactionFailedError

.. autoclass:: DoomedTransaction

.. autoclass:: TransientError

.. autoclass:: InvalidSavepointRollbackError

.. autoclass:: NoTransaction

.. autoclass:: AlreadyInTransaction

.. autoclass:: ExtensionOwnershipError

.. autoclass:: ExtensionFieldConflict

Extension Field Ownership
-------------------------

.. module:: transaction._extension

.. autoclass:: ExtensionOwnershipRegistry
   :members:

.. autoclass:: OwnedExtensionDict
   :members:

.. autoclass:: ExtensionField
   :members:

.. autoclass:: ExtensionMarker
   :members:

.. autoclass:: OwnerExtensionView
   :members:

API Objects
===========

.. automodule:: transaction

.. autoclass:: Transaction

.. autoclass:: TransactionManager

   .. automethod:: __enter__

      Alias for :meth:`get`

   .. automethod:: __exit__

      On error, aborts the current transaction.  Otherwise, commits.

.. autoclass:: ThreadTransactionManager

.. autoclass:: Savepoint
