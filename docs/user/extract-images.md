# Extract Images

```{note}
In order to use the following code you need to install optional
dependencies, see [installation guide](installation.md).
```

Every page of a PDF document can contain an arbitrary number of images.
The names of the files may not be unique.

```{warning}
The names can contain arbitrary characters. Please make sure to sanitize them before
using them to write the file content to the disk for example.
```

```{testsetup}
pypdf_test_setup("user/extract-images", {
    "example.pdf": "../resources/example.pdf",
})
```

```{testcode}
from pypdf import PdfReader

reader = PdfReader("example.pdf")

page = reader.pages[0]

for i, image_file_object in enumerate(page.images):
    file_name = "out-image-" + str(i) + "-" + image_file_object.name
    image_file_object.image.save(file_name)
```

## Other images

Some other objects can contain images, such as stamp annotations.

You can extract the image from the annotation with the following code:

```{testcode}
from pypdf import PdfReader

reader = PdfReader("example.pdf")
im = (
    reader.pages[0]["/Annots"][4]["/Parent"]
    .get_object()["/AP"]["/N"]["/Resources"]["/XObject"]["/Im4"]
    .decode_as_image()
)

im.save("out-annotation-image.png")
```

## Error handling

Iterating over `page.images` directly will raise an exception on the first issue.
If you expect some more or less broken PDF files, but still want to retrieve as many images as possible,
consider making this a multistep process:

```{testcode}
from pypdf import PdfReader

reader = PdfReader("example.pdf")

for page in reader.pages:
    for name in page.images.keys():
        try:
            # Try to retrieve actual image.
            image = page.images[name]
        except Exception as exception:
            # Handle exceptions.
            pass
```

## Per-page and whole-document inventory

When you need to count or reconcile images across pages -- for example a
contract inventory that reports images page by page -- use
`PageObject.image_inventory()` for one page or `PdfReader.image_inventory()`
for the whole document. Both entry points share the same accounting core, so a
given resource gets the same summary and attribution in either query and
independently of the order in which pages are opened:

```python
from pypdf import PdfReader

reader = PdfReader("contract.pdf")

# Whole-document inventory in stable page-tree order.
report = reader.image_inventory()

for entry in report.entries:
    # entry.identity.page_number is the stable zero-based page position.
    # entry.identity.chain is the resource path, e.g. ("/XObject", "/Im0").
    # entry.object_reference is the image object id/generation (a stable TID),
    # which keeps same-named resources on different pages distinct.
    # entry.digest is a sha256 summary of the extracted image bytes.
    print(entry.page_number, entry.identity.chain, entry.object_reference, entry.digest)

# Broken or missing references are reported, never counted or borrowed from
# another page; healthy resources inherited from a parent /Pages node are kept
# and marked with identity.inherited=True.
for issue in report.issues:
    print(issue.page_number, issue.kind, issue.chain_text, issue.reference_text, issue.message)

# The per-page query returns the same records as the corresponding slice of
# the document report:
page_report = reader.pages[0].image_inventory()
assert page_report.digest_map() == {
    key: digest
    for key, digest in report.digest_map().items()
    if key[0] == 0
}

# Use strict=True to raise ImageInventoryError (with all localized issues)
# instead of collecting diagnostics.
reader.image_inventory(strict=True)
```

An image enters `report.entries` only when both its attribution (the page's
effective `/Resources` chain, including inherited resources) and its content
(decoding and digest) are determinable. The document walk processes one image
at a time and releases resolved image objects from the reader cache, so the
additional memory stays bounded for large archives.
