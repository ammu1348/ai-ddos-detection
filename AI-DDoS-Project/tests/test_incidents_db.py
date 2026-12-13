import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["AEGIS_DB_PATH"] = os.path.join(os.path.dirname(__file__), "test_aegis.db")

from src.incidents_db import save_incident, list_incidents, severity_for


def test_severity_bands():
    assert severity_for(0.99) == "critical"
    assert severity_for(0.85) == "high"
    assert severity_for(0.60) == "medium"
    assert severity_for(0.10) == "low"


def test_save_and_list():
    if os.path.exists(os.environ["AEGIS_DB_PATH"]):
        os.unlink(os.environ["AEGIS_DB_PATH"])
    incident_id = save_incident("sample.pcap", 0.9999, "Bwd Packets/s (+4.41)")
    rows = list_incidents()
    assert rows[0]["id"] == incident_id
    assert rows[0]["severity"] == "critical"
    assert rows[0]["status"] == "open"
