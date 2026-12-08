from psycopg2 import extensions, extras
assert extensions.libpq_version()>120000 and extras.LogicalReplicationConnection
print("baseline OK")
