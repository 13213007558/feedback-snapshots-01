from h2.connection import H2Connection
from h2.config import H2Configuration
c=H2Connection(); s=H2Connection(config=H2Configuration(client_side=False)); c.initiate_connection(); s.initiate_connection(); assert s.receive_data(c.data_to_send()); assert c.receive_data(s.data_to_send())
print("baseline OK")
