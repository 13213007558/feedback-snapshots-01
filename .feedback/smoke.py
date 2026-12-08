from io import BytesIO
from py7zr import SevenZipFile
f=BytesIO()
with SevenZipFile(f,'w') as arc: arc.writestr(b'baseline','data')
f.seek(0)
with SevenZipFile(f,'r') as arc: assert arc.getnames()==['data'] and arc.testzip() is None
print("baseline OK")
