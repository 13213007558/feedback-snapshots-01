# dissect.regf

A Dissect module implementing a parser for Windows registry file format, used to store application and OS configuration
on Windows operating systems. For more information, please see [the
documentation](https://docs.dissect.tools/en/latest/projects/dissect.regf/index.html).

## Requirements

This project is part of the Dissect framework and requires Python.

Information on the supported Python versions can be found in the Getting Started section of [the documentation](https://docs.dissect.tools/en/latest/index.html#getting-started).

## Installation

`dissect.regf` is available on [PyPI](https://pypi.org/project/dissect.regf/).

```bash
pip install dissect.regf
```

This module is also automatically installed if you install the `dissect` package.

## Build and test instructions

This project uses `tox` to build source and wheel distributions. Run the following command from the root folder to build
these:

```bash
tox -e build
```

The build artifacts can be found in the `dist/` directory.

`tox` is also used to run linting and unit tests in a self-contained environment. To run both linting and unit tests
using the default installed Python version, run:

```bash
tox
```

For a more elaborate explanation on how to build and test the project, please see [the
documentation](https://docs.dissect.tools/en/latest/contributing/tooling.html).

## Work-order value view

`dissect.regf.workorder` adds a investigation work-order view for value reads. The outbound
`WorkOrderTicket` only carries the approved vocabulary: registered `REG_*` type names, a public
branch codename, a status and a registered failure stage, plus an `access_id`/`location_code`
correlation token. The internal `AccessRecord` (held by the investigator) keeps the shared parsed
result, the complete assembled bytes, the captured exception text and the exact cells/file
positions actually read from the hive.

```python
from dissect.regf import RegistryHive, WorkOrderView, BranchRegistry

with open("SYSTEM", "rb") as fh:
    hive = RegistryHive(fh)
    key = hive.open(r"ControlSet001\Control\Lsa")
    view = WorkOrderView(hive, branches=BranchRegistry({(hive.filename, key.path): "BRANCH-CASE-001"}))
    for record in view.read_key(key):
        print(record.ticket.render_text())      # approved outbound work-order text
        print(record.to_internal_dict())        # full content, error text and locations
```

A deterministic, local scenario (one ordinary `REG_SZ` string plus a two-segment BigData
`REG_MULTI_SZ` value that fails strict decoding after the cells are joined, and an unregistered
type control) is built by `dissect.regf.workorder_fixture` and demonstrated by:

```bash
python examples/workorder_demo.py --out /tmp/regf-workorder-demo
```

The demo writes the outbound ticket text/JSON and the internal investigation report alongside the
generated hive. The acceptance-style checks live in `tests/test_workorder.py`.

## Contributing

The Dissect project encourages any contribution to the codebase. To make your contribution fit into the project, please
refer to [the development guide](https://docs.dissect.tools/en/latest/contributing/developing.html).

## Copyright and license

Dissect is released as open source by Fox-IT (<https://www.fox-it.com>) part of NCC Group Plc
(<https://www.nccgroup.com>).

Developed by the Dissect Team (<dissect@fox-it.com>) and made available at <https://github.com/fox-it/dissect>.

License terms: AGPL3 (<https://www.gnu.org/licenses/agpl-3.0.html>). For more information, see the LICENSE file.
