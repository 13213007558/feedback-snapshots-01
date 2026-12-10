![Supported Python versions](https://img.shields.io/badge/python-3.7+-blue.svg) [![Twitter](https://img.shields.io/twitter/follow/skelsec?label=skelsec&style=social)](https://twitter.com/intent/follow?screen_name=skelsec)

## :triangular_flag_on_post: Sponsors

If you like this project, consider sponsoring it on GitHub! [Sponsors](https://github.com/sponsors/skelsec/)

# minidump
Python library to parse and read Microsoft minidump file format. Can create minidumps on Windows machines using the windows API (implemented with ctypes).

# Requirements
Python >= 3.6

# Basic Usage
This module is primarily intended to be used as a library, however for the sake of demonstarting its capabilities there is a command line tool implemented called `minidump`. This tool has the following modes of operation.

#### Console
One-shot parsing and information retrieval.  
  
```minidump.py --all <mindidump file>  ```  
See help for possible options.
#### Shell
There is and interactive command shell to get all info (modules, threads, excetpions etc) and browse the virtual memory of the process dumped (read/read int/read uint/move/peek/tell)  
  
```minidump.py -i <mindidump file>  ```  
Once in the shell, all commands are documented. Use the `?` command to see all options.

# Advanced usage
After parsing the minidump file, you can use the MinidumpFileReader and MinidumpBufferedReader objects to perform various searches/reads in the dumped process' address space.  
Those objects will be able to read and search the VA of the dumped process and have a notion on integer sizes based on the CPU arch.

# Creating minidump file
The ```createminidump.py``` script in the utils folder uses the Windows API to create minidump files. This script can also dump processes running on a different user context by enabling ```SeDebugPrivilege```.  
Of course it only works if you are running it as administrator or a use that has ```SeDebugPrivilege```.

# Thread contexts and truncated records
After parsing, every thread's context is resolved through an identity-bound,
range-bounded layer (`minidump.threadcontext`). Each `MINIDUMP_THREAD` keeps
its own `ThreadId` and `ThreadContext` location (file RVA plus declared size);
the context bytes are read from that exact range into a private buffer and
parsed with the canonical x64/WOW64 `CONTEXT` layout. A short read or a
context shorter than the full structure is reported for the **original**
thread only, together with its file range, instead of being silently
zero-filled or attributed to another thread.

```python
from minidump.minidumpfile import MinidumpFile

mf = MinidumpFile.parse("crash.dmp")
for report in mf.resolve_thread_contexts():
    if report.ok:
        print(report.thread_id, hex(report.context.Rip))
    else:
        print("incomplete", report.thread_id, report.status, report.file_range, report.error)

report = mf.get_thread_context(1234)  # ThreadContextReport; report.context is the CONTEXT when report.ok
```

The asynchronous entry point provides the same contract:

```python
from minidump.aminidumpfile import AMinidumpFile

amf = await AMinidumpFile.parse("crash.dmp")
reports = await amf.resolve_thread_contexts()
```

The per-thread report is also attached as `thread.ContextReport`, and
`thread.ContextObject` is the parsed context for complete records or `None`
for insufficient ones. Sync and async resolve the same ranges and produce
identical register values for healthy threads, including when several dumps
are read in an interleaved order. The replayable acceptance checks live in
`tests/` and `scripts/verify_thread_context_77761.py`.

# Installing
```python3 setup.py install```
