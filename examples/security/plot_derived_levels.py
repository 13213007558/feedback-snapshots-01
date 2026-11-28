"""
==================================================
Carry a data classification level through derivation
==================================================

This example builds two fully synthetic single-frame images and shows how the
level recorded on each one survives the existing compression and decompression
entries. The first object keeps its level through a lossless re-encode. The
second object is released at a lower level using an explicit application
approval, and the example finally shows that a write which fails partway
through leaves no delivery file and no change to the original input.

The example needs NumPy, but no external DICOM data.
"""

# authors : pydicom contributors
# license : MIT

import os
from tempfile import TemporaryDirectory

import numpy as np

from pydicom import dcmread, dcmwrite, filewriter, security
from pydicom.dataset import Dataset, FileMetaDataset
from pydicom.uid import RLELossless, SecondaryCaptureImageStorage

PIXELS = np.array([[0, 64], [128, 255]], dtype=np.uint8)


def synthetic(index, level):
    """Return a fully synthetic, uncompressed image at `level`."""
    ds = Dataset()
    ds.file_meta = FileMetaDataset()
    ds.SOPClassUID = SecondaryCaptureImageStorage
    ds.SOPInstanceUID = f"2.25.{index}"
    ds.set_pixel_data(PIXELS, "MONOCHROME2", 8, generate_instance_uid=False)
    ds.SOPInstanceUID = f"2.25.{index}"
    ds.file_meta.MediaStorageSOPInstanceUID = ds.SOPInstanceUID
    security.assign_level(ds, level)
    return ds


def describe(path):
    """Print the header, identifiers and level actually stored in `path`."""
    ds = dcmread(path)
    with open(path, "rb") as f:
        prefix = f.read(132)[128:132]

    print(f"{os.path.basename(path)}:")
    print(f"  DICM prefix      : {prefix!r}")
    print(f"  Transfer syntax  : {ds.file_meta.TransferSyntaxUID.name}")
    print(f"  SOP Instance UID : {ds.SOPInstanceUID}")
    print(f"  Media storage UID: {ds.file_meta.MediaStorageSOPInstanceUID}")
    print(f"  Level            : {security.get_level(ds)}")
    return ds


def main():
    with TemporaryDirectory() as tmpdir:
        restricted = os.path.join(tmpdir, "restricted.dcm")
        dcmwrite(restricted, synthetic(1, "RESTRICTED"), enforce_file_format=True)

        # 1. A lossless re-encode keeps the input's level.
        ds = dcmread(restricted)
        ds.compress(RLELossless, generate_instance_uid=True)
        preserved = os.path.join(tmpdir, "preserved.dcm")
        ds.save_as(preserved, enforce_file_format=True)

        # 2. An approved release may assign a lower level, and the approval is
        #    written into the delivered file's provenance.
        ds = dcmread(preserved)
        ds.decompress(generate_instance_uid=True)
        ds.set_pixel_data(ds.pixel_array.astype("uint16"), "MONOCHROME2", 8)
        approval = security.ReleaseApproval(
            target="PUBLIC",
            approver="release-bot",
            reference="REL-EX-001",
            current="RESTRICTED",
        )
        released = os.path.join(tmpdir, "released.dcm")
        ds.save_as(released, enforce_file_format=True, approval=approval)

        # 3. A write that fails partway through leaves no delivery file and
        #    the input can still be used for a retry.
        retry_source = dcmread(preserved)
        retry_source.decompress(generate_instance_uid=True)
        destination = os.path.join(tmpdir, "delivery.dcm")
        write_element = filewriter.write_data_element

        def stop_at_pixel_data(fp, element, *args, **kwargs):
            if element.tag == 0x7FE00010:
                raise OSError("synthetic interruption")
            return write_element(fp, element, *args, **kwargs)

        filewriter.write_data_element = stop_at_pixel_data
        try:
            retry_source.save_as(destination, enforce_file_format=True)
        except OSError as exc:
            print(f"interrupted write: {exc}")
        finally:
            filewriter.write_data_element = write_element

        print(f"delivery file exists: {os.path.exists(destination)}")
        print(f"original unchanged  : {os.path.isfile(restricted)}")

        retry_source.save_as(destination, enforce_file_format=True)

        print()
        for path in (restricted, preserved, released, destination):
            describe(path)


if __name__ == "__main__":
    main()
