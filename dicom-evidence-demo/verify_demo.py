"""Read-only re-read verification for the synthetic DICOM evidence demo.

Re-opens every file from disk and records three distinct layers so a reviewer
can see what each kind of evidence can and cannot prove:

  1. byte layer      : whole-file SHA-256 (what a byte digest actually covers)
  2. pixel layer     : decoded pixel_array and raw frame bytes SHA-256
  3. meaning layer   : identity UIDs, interpretation metadata, presentation metadata

Writes out/manifest.json and prints a human-readable report.
"""
import hashlib
import json
import os

from pydicom import dcmread

ROOT = os.path.dirname(os.path.abspath(__file__))
DCM = os.path.join(ROOT, "dcm")
OUT = os.path.join(ROOT, "out")
os.makedirs(OUT, exist_ok=True)

FILES = {
    "A": "A_original_implicit.dcm",
    "B": "B_lossless_deflated.dcm",
    "C": "C_meta_intercept.dcm",
}

INTERP_TAGS = [
    "PhotometricInterpretation", "SamplesPerPixel", "BitsAllocated",
    "BitsStored", "HighBit", "PixelRepresentation", "PixelSpacing",
    "ImagePositionPatient", "ImageOrientationPatient",
    "RescaleSlope", "RescaleIntercept", "RescaleType",
]
PRESENT_TAGS = ["WindowCenter", "WindowWidth"]
IDENTITY_TAGS = [
    "SOPClassUID", "SOPInstanceUID", "SeriesInstanceUID", "StudyInstanceUID",
]


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def element_table(ds):
    table = {}
    for elem in ds:
        if elem.tag == 0x7FE00010:  # Pixel Data
            continue
        table[elem.keyword] = {
            "tag": str(elem.tag),
            "vr": elem.VR,
            "value": str(elem.value),
        }
    return table


def inspect(path):
    ds = dcmread(path)  # fresh read from disk, default transfer-syntax handling
    arr = ds.pixel_array
    record = {
        "file": os.path.basename(path),
        "size_bytes": os.path.getsize(path),
        "byte_layer": {
            "whole_file_sha256": sha256_bytes(open(path, "rb").read()),
        },
        "encoding_layer": {
            "transfer_syntax_uid": str(ds.file_meta.TransferSyntaxUID),
            "transfer_syntax_name": ds.file_meta.TransferSyntaxUID.name,
            "is_implicit_vr": bool(ds.is_implicit_VR),
            "raw_pixeldata_sha256": sha256_bytes(ds.PixelData),
            "raw_pixeldata_length": len(ds.PixelData),
        },
        "pixel_layer": {
            "shape": list(arr.shape),
            "dtype": str(arr.dtype),
            "decoded_pixels_sha256": sha256_bytes(arr.tobytes()),
            "first_row_samples": arr[0, :].tolist(),
        },
        "identity_layer": {t: str(getattr(ds, t)) for t in IDENTITY_TAGS},
        "interpretation_layer": {t: str(getattr(ds, t)) for t in INTERP_TAGS},
        "presentation_layer": {t: str(getattr(ds, t)) for t in PRESENT_TAGS},
        "_elements": element_table(ds),
    }
    return ds, record


records = {}
datasets = {}
for key, name in FILES.items():
    datasets[key], records[key] = inspect(os.path.join(DCM, name))


def diff_elements(rec_x, rec_y):
    ex, ey = rec_x["_elements"], rec_y["_elements"]
    changed, only_x, only_y = [], [], []
    for k in sorted(set(ex) | set(ey)):
        if k in ex and k not in ey:
            only_x.append(k)
        elif k in ey and k not in ex:
            only_y.append(k)
        elif ex[k]["value"] != ey[k]["value"]:
            changed.append({"keyword": k, "x": ex[k]["value"], "y": ey[k]["value"]})
    return changed, only_x, only_y


def pair_summary(x, y):
    rx, ry = records[x], records[y]
    changed, only_x, only_y = diff_elements(rx, ry)
    return {
        "pair": f"{x} vs {y}",
        "whole_file_hash_equal":
            rx["byte_layer"]["whole_file_sha256"] == ry["byte_layer"]["whole_file_sha256"],
        "raw_pixeldata_hash_equal":
            rx["encoding_layer"]["raw_pixeldata_sha256"] ==
            ry["encoding_layer"]["raw_pixeldata_sha256"],
        "decoded_pixel_hash_equal":
            rx["pixel_layer"]["decoded_pixels_sha256"] ==
            ry["pixel_layer"]["decoded_pixels_sha256"],
        "transfer_syntax_equal":
            rx["encoding_layer"]["transfer_syntax_uid"] ==
            ry["encoding_layer"]["transfer_syntax_uid"],
        "identity_uids_equal":
            rx["identity_layer"] == ry["identity_layer"],
        "interpretation_equal":
            rx["interpretation_layer"] == ry["interpretation_layer"],
        "presentation_equal":
            rx["presentation_layer"] == ry["presentation_layer"],
        "changed_dataset_elements": changed,
        "elements_only_in_x": only_x,
        "elements_only_in_y": only_y,
    }


comparisons = {
    "A_vs_B_lossless_transform": pair_summary("A", "B"),
    "A_vs_C_metadata_change": pair_summary("A", "C"),
}

stored = int(datasets["A"].pixel_array[6, 2])  # sample value 50
def to_value(ds, sample):
    return float(ds.RescaleSlope) * sample + float(ds.RescaleIntercept)

interpretation_demo = {
    "stored_sample_value": stored,
    "formula": "output = RescaleSlope * stored + RescaleIntercept",
    "A_value": to_value(datasets["A"], stored),
    "B_value": to_value(datasets["B"], stored),
    "C_value": to_value(datasets["C"], stored),
    "note": "A and B map the same sample to the same HU; C maps it to a different value.",
}

manifest = {
    "tool": {"library": "pydicom", "version": __import__("pydicom").__version__},
    "files": {k: {kk: vv for kk, vv in v.items() if kk != "_elements"}
              for k, v in records.items()},
    "comparisons": comparisons,
    "interpretation_demo": interpretation_demo,
}
with open(os.path.join(OUT, "manifest.json"), "w") as fh:
    json.dump(manifest, fh, indent=2, ensure_ascii=False)


def line(s=""):
    print(s)

line("=" * 78)
line("DICOM EVIDENCE DEMO - READ-ONLY RE-READ VERIFICATION")
line("=" * 78)
for key, rec in records.items():
    line(f"\n[{key}] {rec['file']}  ({rec['size_bytes']} bytes)")
    line(f"  whole-file SHA-256 : {rec['byte_layer']['whole_file_sha256']}")
    line(f"  transfer syntax    : {rec['encoding_layer']['transfer_syntax_uid']} "
         f"({rec['encoding_layer']['transfer_syntax_name']}), implicitVR="
         f"{rec['encoding_layer']['is_implicit_vr']}")
    line(f"  raw PixelData hash : {rec['encoding_layer']['raw_pixeldata_sha256']} "
         f"({rec['encoding_layer']['raw_pixeldata_length']} bytes)")
    line(f"  decoded pixel hash : {rec['pixel_layer']['decoded_pixels_sha256']} "
         f"{rec['pixel_layer']['shape']} {rec['pixel_layer']['dtype']}")
    line(f"  SOPInstanceUID     : {rec['identity_layer']['SOPInstanceUID']}")
    line(f"  RescaleIntercept   : {rec['interpretation_layer']['RescaleIntercept']} "
         f"(slope {rec['interpretation_layer']['RescaleSlope']}, "
         f"type {rec['interpretation_layer']['RescaleType']})")
    line(f"  WindowCenter/Width : {rec['presentation_layer']['WindowCenter']}/"
         f"{rec['presentation_layer']['WindowWidth']} (presentation only)")

for label, comp in comparisons.items():
    line("\n" + "-" * 78)
    line(label)
    for field in [
        "whole_file_hash_equal", "raw_pixeldata_hash_equal",
        "decoded_pixel_hash_equal", "transfer_syntax_equal",
        "identity_uids_equal", "interpretation_equal", "presentation_equal",
    ]:
        line(f"  {field:28s}: {comp[field]}")
    if comp["changed_dataset_elements"]:
        line("  changed dataset elements:")
        for ch in comp["changed_dataset_elements"]:
            line(f"    - {ch['keyword']}: {ch['x']}  ->  {ch['y']}")

line("\n" + "-" * 78)
line("INTERPRETATION IMPACT (identical stored samples, different meaning)")
line(f"  stored sample = {interpretation_demo['stored_sample_value']}")
line(f"  A output = {interpretation_demo['A_value']}   B output = "
     f"{interpretation_demo['B_value']}   C output = {interpretation_demo['C_value']}")
line(f"  -> A and B agree; C differs by "
     f"{interpretation_demo['A_value'] - interpretation_demo['C_value']:.0f} "
     "despite byte-identical decoded pixels.")
line("\nmanifest written to out/manifest.json")
