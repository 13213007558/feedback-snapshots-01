from litestar import Litestar, get


@get("/reports/expensive", cache=True)
async def expensive_report() -> dict:
    return {"status": "ok"}


app = Litestar([expensive_report])


async def refresh_report() -> None:
    # the cache key for a request can be derived with app.build_response_cache_key(request)
    key = "GET/reports/expensive"

    # revoke every cached representation for this key in the current process
    await app.invalidate_response_cache(key)

    # if the revocation was premature, lift it; the next request fills a fresh generation
    await app.recover_response_cache(key)
