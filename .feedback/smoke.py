from construct import Struct, Int16ub, Bytes, this
s=Struct('n'/Int16ub,'data'/Bytes(this.n)); assert s.parse(s.build(dict(n=3,data=b'lab'))).data==b'lab'
print("baseline OK")
