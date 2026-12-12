"""Log storage: Elasticsearch when configured, otherwise an in-memory list.

The original module connected to localhost:9200 at import time, so the API
could not start without a running cluster. Set ELASTICSEARCH_URL to use one.
"""
import os

_ES_URL = os.environ.get("ELASTICSEARCH_URL")
_memory: dict[str, list[dict]] = {}

if _ES_URL:
    from elasticsearch import Elasticsearch

    es = Elasticsearch(_ES_URL)
else:
    es = None


def index_log(index_name, log_data):
    """Store one log document."""
    if es is not None:
        es.index(index=index_name, document=log_data)
    else:
        _memory.setdefault(index_name, []).append(dict(log_data))


def search_logs(index_name, query):
    """Run an Elasticsearch query; the memory backend supports {"match": {field: text}} only."""
    if es is not None:
        return es.search(index=index_name, query=query)["hits"]["hits"]
    (field, text), = query["match"].items()
    words = str(text).lower().split()
    return [{"_source": doc} for doc in _memory.get(index_name, [])
            if all(w in str(doc.get(field, "")).lower() for w in words)]
