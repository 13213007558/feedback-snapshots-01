from io import StringIO
from twisted.logger import FileLogObserver, LogPublisher, Logger
out=StringIO(); log=Logger(observer=LogPublisher(FileLogObserver(out,lambda e:e['log_format']+'\n'))); log.info('baseline'); assert out.getvalue()=='baseline\n'
print("baseline OK")
