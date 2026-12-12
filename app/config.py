import os


class Config:
    ELASTICSEARCH_URL = os.environ.get("ELASTICSEARCH_URL")  # unset = in-memory log store
    SECRET_KEY = os.environ.get("SECRET_KEY", "dev-only-not-secret")
