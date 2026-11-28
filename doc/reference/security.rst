.. _api_security:

Data Classification Levels (:mod:`pydicom.security`)
====================================================

.. currentmodule:: pydicom.security

Helpers for recording the protection level of a dataset and carrying it through
derivation. See :doc:`/guides/user/data_classification` for guidance.

.. autosummary::
   :toctree: generated/

   LEVEL_TAG
   LEVEL_PROVENANCE_TAG
   LEVEL_CREATOR_TAG
   DEFAULT_LEVELS
   DEFAULT_POLICY
   LevelPolicy
   ReleaseApproval
   LevelRecord
   LevelError
   LevelPolicyError
   LevelApprovalError
   normalize_level
   get_level
   get_level_record
   assign_level
   set_level
   apply_derived_record
   validate_approval
   changes_level
   approve_release
   released
   clear_pending_approvals
   take_pending_approval
   resolve_approval
   level_for_write
   snapshot_level
   restore_level
   check_stored_level
