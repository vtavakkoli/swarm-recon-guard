"""Lab-only canonical-to-catalog route adapter for cross-service transfer."""
from __future__ import annotations


def upstream_request(variant, path, query_items):
    if variant == "municipal":
        return path, query_items
    if variant != "catalog":
        raise ValueError("Unknown synthetic service variant")
    parts = path.strip("/").split("/")
    if len(parts)==4 and parts[:3]==["api","v1","tickets"]:
        return "/catalog/items/"+parts[3], query_items
    if parts==["api","v1","permits","search"]:
        query=dict(query_items)
        prefix=query.get("prefix","")
        # Only the canonical two-character synthetic resource namespace is accepted.
        if len(prefix)!=2 or not prefix.isascii() or not prefix.isalnum():
            return "/catalog/invalid", []
        return "/catalog/groups/"+prefix, [(k,v) for k,v in query_items if k!="prefix"]
    if len(parts)==5 and parts[:3]==["api","v1","zones"] and parts[4]=="status":
        return "/catalog/sections/"+parts[3], query_items
    return "/catalog/invalid", []
