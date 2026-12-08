from sqlalchemy import create_engine,text
engine=create_engine('sqlite://');
with engine.connect() as c: assert c.execute(text('select 23')).scalar()==23
engine.clear_compiled_cache(); engine.dispose()
print("baseline OK")
