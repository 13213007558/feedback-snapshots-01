"""Build a minimal synthetic DICOM evidence demo.

Produces three Part 10 files in ./dcm:
  A_original_implicit.dcm   Implicit VR LE, RescaleIntercept = -1024
  B_lossless_deflated.dcm   Deflated Explicit VR LE (one lossless transform)
  C_meta_intercept.dcm      Implicit VR LE, RescaleIntercept = 0 (interpretation change)

Pixels are identical samples in all three; UIDs are held constant on purpose.
"""
import os
import numpy as np
from pydicom.dataset import Dataset, FileMetaDataset
from pydicom.uid import (
    ImplicitVRLittleEndian,
    DeflatedExplicitVRLittleEndian,
    CTImageStorage,
    generate_uid,
)
from pydicom.encaps import encapsulate  # noqa: F401  (availability check)

OUT = os.path.join(os.path.dirname(__file__), "dcm")
os.makedirs(OUT, exist_ok=True)

ROWS = COLS = 8
SOP_CLASS = CTImageStorage
# Deterministic, DICOM-valid numeric UIDs (fixed entropy => reproducible).
SOP_INSTANCE = generate_uid(entropy_srcs=["20261128-demo-sop-0001"])
STUDY_UID = generate_uid(entropy_srcs=["20261128-demo-study"])
SERIES_UID = generate_uid(entropy_srcs=["20261128-demo-series"])
IMPL_CLASS = generate_uid(entropy_srcs=["20261128-demo-impl"])

# Deterministic synthetic samples: row-major gradient, stored value 0..127.
pixels = np.fromfunction(
    lambda r, c: (r * COLS + c).astype(np.uint16), (ROWS, COLS), dtype=np.uint16
)


def base_dataset():
    ds = Dataset()
    ds.SOPClassUID = SOP_CLASS
    ds.SOPInstanceUID = SOP_INSTANCE
    ds.StudyInstanceUID = STUDY_UID
    ds.SeriesInstanceUID = SERIES_UID
    ds.Modality = "CT"
    ds.PatientName = "DEMO^EVIDENCE"
    ds.PatientID = "DEMO-0001"
    ds.Rows = ROWS
    ds.Columns = COLS
    ds.SamplesPerPixel = 1
    ds.PhotometricInterpretation = "MONOCHROME2"
    ds.BitsAllocated = 16
    ds.BitsStored = 16
    ds.HighBit = 15
    ds.PixelRepresentation = 0
    ds.PixelSpacing = [1.0, 1.0]
    ds.ImagePositionPatient = [0.0, 0.0, 0.0]
    ds.ImageOrientationPatient = [1.0, 0.0, 0.0, 0.0, 1.0, 0.0]
    # Interpretation layer: stored value -> Hounsfield unit.
    ds.RescaleSlope = 1
    ds.RescaleIntercept = -1024
    ds.RescaleType = "HU"
    # Presentation-only layer (does not change stored samples/measurement).
    ds.WindowCenter = 40
    ds.WindowWidth = 400
    ds.PixelData = pixels.tobytes()
    ds.is_little_endian = True
    ds.is_implicit = True
    return ds


def file_meta(transfer_syntax):
    meta = FileMetaDataset()
    meta.MediaStorageSOPClassUID = SOP_CLASS
    meta.MediaStorageSOPInstanceUID = SOP_INSTANCE
    meta.TransferSyntaxUID = transfer_syntax
    meta.ImplementationClassUID = IMPL_CLASS
    return meta


# A: original, Implicit VR Little Endian (uncompressed).
ds_a = base_dataset()
ds_a.file_meta = file_meta(ImplicitVRLittleEndian)
ds_a.is_implicit = True
path_a = os.path.join(OUT, "A_original_implicit.dcm")
ds_a.save_as(path_a, enforce_file_format=True)

# B: one lossless transform -> Deflated Explicit VR Little Endian.
ds_b = base_dataset()
ds_b.file_meta = file_meta(DeflatedExplicitVRLittleEndian)
ds_b.is_implicit = False
path_b = os.path.join(OUT, "B_lossless_deflated.dcm")
ds_b.save_as(path_b, enforce_file_format=True)

# C: same encoding as A, only RescaleIntercept changed (-1024 -> 0).
ds_c = base_dataset()
ds_c.RescaleIntercept = 0
ds_c.file_meta = file_meta(ImplicitVRLittleEndian)
ds_c.is_implicit = True
path_c = os.path.join(OUT, "C_meta_intercept.dcm")
ds_c.save_as(path_c, enforce_file_format=True)

for p in (path_a, path_b, path_c):
    print("wrote", os.path.relpath(p, os.path.dirname(OUT)), os.path.getsize(p), "bytes")
print("stored pixel sample[0,0..3] =", pixels[0, :4].tolist())
