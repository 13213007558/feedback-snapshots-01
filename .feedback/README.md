# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'from hyperframe.frame import DataFrame, Frame
original = DataFrame(1, data=b'"'"'fixture'"'"')
data = original.serialize()
decoded, count = Frame.parse_frame_header(memoryview(data[:9]))
decoded.parse_body(memoryview(data[9:9+count]))
assert decoded.stream_id == 1 and decoded.data == original.data
print('"'"'Local baseline passed'"'"')'
```
