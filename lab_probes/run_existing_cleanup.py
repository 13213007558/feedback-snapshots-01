import asyncio
import importlib.util
import sys
import traceback
import types

shim = types.ModuleType("pytest_aiohttp")

class AiohttpClient:  # type: ignore[no-redef]
    pass

class AiohttpServer:  # type: ignore[no-redef]
    pass

shim.AiohttpClient = AiohttpClient
shim.AiohttpServer = AiohttpServer
sys.modules["pytest_aiohttp"] = shim

spec = importlib.util.spec_from_file_location(
    "test_web_app_existing", "/work/tests/test_web_app.py"
)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

NOARG = [
    "test_app_ctor",
    "test_cleanup_ctx",
    "test_cleanup_ctx_exception_on_startup",
    "test_cleanup_ctx_exception_on_cleanup",
    "test_cleanup_ctx_cleanup_after_exception",
    "test_cleanup_ctx_multiple_yields",
    "test_cleanup_ctx_with_async_generator_and_asynccontextmanager",
    "test_cleanup_ctx_exception_in_cm_exit",
    "test_cleanup_ctx_mixed_with_exception_in_cm_exit",
]

async def main():
    passed = 0
    for name in NOARG:
        fn = getattr(mod, name)
        try:
            result = fn()
            if asyncio.iscoroutine(result):
                await result
            print("PASS", name, flush=True)
            passed += 1
        except Exception:
            print("FAIL", name, flush=True)
            traceback.print_exc()
            raise
    for exc_cls in (Exception, asyncio.CancelledError):
        try:
            await mod.test_cleanup_ctx_exception_on_cleanup_multiple(exc_cls)
            print("PASS test_cleanup_ctx_exception_on_cleanup_multiple", exc_cls.__name__, flush=True)
            passed += 1
        except Exception:
            print("FAIL multiple", exc_cls.__name__, flush=True)
            traceback.print_exc()
            raise
    print(f"EXISTING_CLEANUP_TESTS_PASS count={passed}", flush=True)

asyncio.run(main())
