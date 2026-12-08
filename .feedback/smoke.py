import asyncio,aiosqlite
async def run():
 async with aiosqlite.connect(':memory:') as db:
  async with db.execute('select 12') as c: assert await c.fetchone()==(12,)
asyncio.run(run())
print("baseline OK")
