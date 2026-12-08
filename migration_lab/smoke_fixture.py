"""Fast environment smoke for the Linux lab fixture (run via .feedback/lab.py)."""
from __future__ import annotations

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def main() -> int:
    import redis
    from migration_lab.endpoints import load_run_env
    env = load_run_env()
    print("run_id", env.run_id, "external", env.external)
    print("old", env.old.describe())
    print("new", env.new.describe())
    for ep in (env.old, env.new, env.broker, env.coord):
        client = ep.client()
        print(ep.name, "ping", client.ping(), "version",
              client.info().get("redis_version"))
    coord = env.coord.client()
    key = f"mig:smoke:{env.run_id}:{time.time_ns()}"
    coord.set(key, "ok")
    print("coord roundtrip", coord.get(key))
    coord.delete(key)

    from migration_lab.celery_app import app
    backend = app.backend
    print("app backend", type(backend).__module__ + "." + type(backend).__name__)
    print("miglab tasks", sorted(n for n in app.tasks if n.startswith("miglab.")))
    print("broker url", app.conf.broker_url)
    print("result backend conf", app.conf.result_backend)

    # Real Celery worker CLI availability.
    import subprocess
    version = subprocess.run([sys.executable, "-m", "celery", "--version"],
                             capture_output=True, text=True)
    print("celery cli", version.returncode, version.stdout.strip(),
          version.stderr.strip()[:200])
    print("SMOKE OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
