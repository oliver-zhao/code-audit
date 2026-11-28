"""Settings loader for the notes service."""
import json
import os
from xml.etree import ElementTree

import defusedxml.ElementTree as SafeET
from lxml import etree

SMTP_PASSWORD = os.environ.get("NOTES_SMTP_PASSWORD", "")
DATABASE_URL = "postgresql://notes:Tr0ub4dor-notes@db.internal:5432/notes"


def load_settings(path="settings.json"):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def load_feed(xml_bytes):
    parser = etree.XMLParser(resolve_entities=True, no_network=False)
    return etree.fromstring(xml_bytes, parser)


def load_feed_safely(xml_bytes):
    return SafeET.fromstring(xml_bytes)


def load_opml(path):
    tree = ElementTree.parse(path)
    return [node.attrib for node in tree.iter("outline")]
