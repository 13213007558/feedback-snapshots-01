.. _guide_data_classification:

Data Classification Levels
==========================

.. currentmodule:: pydicom

Imaging pipelines that decode, compress or reformat pixel data usually change
the transfer syntax, the SOP Instance UID and other metadata before handing the
result to another party. Those changes do not change how sensitive the content
is: a derived object must start at the protection level of the object it came
from, and it may only be assigned a lower level when the application explicitly
approves that particular derived object.

:mod:`pydicom.security` provides a small vocabulary for that rule:

* a level label recorded in the dataset,
* a provenance record describing where the level came from, and
* an application approval that is required to release a derived object at a
  different level.

Recording a level
-----------------

Use :func:`~pydicom.security.assign_level` for a newly created object (for
example a synthetic input) that does not have a level yet:

.. code-block:: python

    from pydicom import dcmread
    from pydicom.security import assign_level, get_level

    ds = dcmread("input.dcm")
    assign_level(ds, "RESTRICTED")
    assert get_level(ds) == "RESTRICTED"

The level is stored in the private element ``(0011,1001)`` and is written to the
file together with the dataset, so :func:`~pydicom.dcmread` reads it back.
Changing the level of an object that already has one requires an approval (see
below); calling ``assign_level()`` with a different level raises
:class:`~pydicom.security.LevelPolicyError`.

The order of the labels decides what counts as a downgrade. The default policy
is ``("PUBLIC", "INTERNAL", "RESTRICTED", "SECRET")`` from least to most
protected. Pass a custom :class:`~pydicom.security.LevelPolicy` if your
organisation uses different labels.

Deriving objects
----------------

The existing compression, decompression and pixel data entries carry the level
over automatically:

.. code-block:: python

    ds = dcmread("input.dcm")          # level RESTRICTED
    ds.compress(RLELossless, generate_instance_uid=True)
    ds.save_as("derived.dcm")          # still RESTRICTED

This applies to:

* :meth:`Dataset.compress()<pydicom.dataset.Dataset.compress>` and
  :func:`~pydicom.pixels.compress`
* :meth:`Dataset.decompress()<pydicom.dataset.Dataset.decompress>` and
  :func:`~pydicom.pixels.decompress`
* :meth:`Dataset.set_pixel_data()<pydicom.dataset.Dataset.set_pixel_data>` and
  :func:`~pydicom.pixels.set_pixel_data`
* :func:`~pydicom.dcmwrite` and :meth:`Dataset.save_as()
  <pydicom.dataset.Dataset.save_as>`, which write the recorded level into the
  file and accept the `approval` keyword

The level is written to the file by ``dcmwrite()`` and ``save_as()``; the pixel
data entries update the in-memory record, which those writes then encode.

A derivation that assigns a new SOP Instance UID also records the derivation in
the provenance element ``(0011,1002)``: the source level, the source UID and the
delivered UID.

Releasing at a different level
------------------------------

To release a derived object at a lower level the application must approve it
with a :class:`~pydicom.security.ReleaseApproval` that names the approver:

.. code-block:: python

    from pydicom.security import ReleaseApproval

    approval = ReleaseApproval(
        target="PUBLIC",
        approver="release-bot",
        reference="REL-2026-0042",
        current="RESTRICTED",
    )

    ds = dcmread("input.dcm")
    ds.decompress(generate_instance_uid=True)
    ds.set_pixel_data(ds.pixel_array.astype("uint16"), "MONOCHROME2", 8)
    ds.save_as("released.dcm", enforce_file_format=True, approval=approval)

The approval is validated before anything is changed:

* a release is only possible for an object that has a recorded level;
* if ``current`` is given it must match the input's level;
* a derived object released at a different level must have its own SOP Instance
  UID, so the input can always be told apart from the release;
* if ``sop_instance_uid`` is given the approval only applies to that object.

If your approval is produced somewhere other than where the derivation happens,
either pass it explicitly or register it for the next derivation:

.. code-block:: python

    from pydicom import security

    security.approve_release(target="PUBLIC", approver="release-bot")
    ds.compress(RLELossless, generate_instance_uid=True)   # consumes the approval

An approval is single use. Use ``with security.released(...)`` to scope it to a
block; an approval left over when the block exits is discarded.

What the file contains
----------------------

After a successful write the encoded file and the dataset's record always agree:

* ``(0011,1001)`` holds the level that applies to the delivered object;
* ``(0011,1002)`` holds the provenance JSON when the object was derived or
  released at a different level;
* the file meta's *Media Storage SOP Instance UID* equals the dataset's SOP
  Instance UID.

The level element is ordinary DICOM data, so a recipient can read it with
:func:`~pydicom.security.get_level` after :func:`~pydicom.dcmread`. Do not edit
it directly: a write fails with :class:`~pydicom.security.LevelPolicyError` if
the element disagrees with the dataset's record. Use an approval instead.

Failed writes
-------------

:func:`~pydicom.dcmwrite` and :meth:`~pydicom.dataset.Dataset.save_as` write a
path destination via a temporary file in the same directory and replace the
destination only after the complete dataset has been written and flushed. If
encoding fails partway through:

* the delivery path is left untouched (or absent if it did not exist);
* the temporary file is removed;
* the dataset's level record is restored, so the same object can be written
  again;
* the original input file is never modified.

Code that derives an object should therefore read from the original input, not
from a partially written delivery.
