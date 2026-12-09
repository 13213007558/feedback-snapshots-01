from hyperframe.frame import Frame, PingFrame
wire = PingFrame(0, opaque_data=b"baseline").serialize()
frame, size = Frame.parse_frame_header(memoryview(wire[:9]))
frame.parse_body(memoryview(wire[9:]))
assert size == 8 and frame.opaque_data == b"baseline"
print("baseline OK")
