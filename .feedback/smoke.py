from io import StringIO
from loguru import logger
sink = StringIO()
handler = logger.add(sink, format="{message}")
logger.info("baseline-marker")
logger.remove(handler)
assert sink.getvalue() == "baseline-marker\n"
print("baseline OK")
