from io import BytesIO
import fastavro
from fastavro import _read_py
buf=BytesIO(); values=[{'value':42}]; sc={'name':'Example','type':'record','fields':[{'name':'value','type':'long'}]}; fastavro.writer(buf,sc,values)
for reader in (fastavro.reader,_read_py.reader):
 buf.seek(0); assert list(reader(buf))==values
print("baseline OK")
