"""Create the tables. Accounts and products are created through the API."""
from app.main import Base, engine

Base.metadata.create_all(engine)
