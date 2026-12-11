#!/usr/bin/env bash
set +e
echo "== whoami =="; id
echo "== python =="; which python3 python; python3 -V
echo "== tools =="
for t in strace perf gdb gdb-multiarch py-spy pyrasite lsof ss netstat curl wget socat; do
  p=$(command -v "$t" 2>/dev/null); printf '%-14s %s\n' "$t" "${p:-MISSING}"
done
echo "== python modules =="
python3 - <<'PY'
for m in ["pytest","waitress","gdb","pyrasite","py_spy","psutil","requests"]:
    try:
        mod=__import__(m); print(m, "OK", getattr(mod,"__version__",""))
    except Exception as e:
        print(m, "NO", type(e).__name__, str(e)[:100])
PY
echo "== waitress import =="
PYTHONPATH=/work/src:/work python3 -c "import waitress; print(waitress.__file__)" 2>&1
echo "== ptrace scope =="; cat /proc/sys/kernel/yama/ptrace_scope 2>/dev/null || echo no-yama
echo "== strace selftest =="
strace -f -e trace=futex -o /tmp/st.out -- python3 -c "import time;time.sleep(0.2)" 2>/tmp/st.err
echo "strace_rc=$?"; tail -2 /tmp/st.err; wc -l /tmp/st.out 2>/dev/null
echo "== perf selftest =="; perf stat -e cycles true 2>&1 | head -4
echo "== resources =="; nproc; free -m 2>/dev/null | head -2
echo "== gdb python =="; gdb --version 2>/dev/null | head -1; gdb -batch -ex "python print('gdb-python-ok')" 2>&1 | tail -2
echo "== write probe =="; touch /work/runtime_lab/results/.write-probe && echo write-ok && rm -f /work/runtime_lab/results/.write-probe
echo "== toolchain done =="
