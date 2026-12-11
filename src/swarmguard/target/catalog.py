"""Independent, synthetic SQLite catalog service. No external data or targets.

The gateway adapter preserves the three canonical semantic namespaces so that
the existing frozen detector can be evaluated without changing feature code.
The underlying resources and database queries are independent of the municipal
service. This is a limited cross-implementation transfer, not production transfer.
"""
from __future__ import annotations

import sqlite3
from fastapi import FastAPI, HTTPException, Query
from swarmguard.config import TICKET_SPACE, PERMIT_PREFIX_SPACE, ZONE_SPACE

app = FastAPI(title="Synthetic library catalog")
ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
db = sqlite3.connect(":memory:", check_same_thread=False)
db.executescript("""
CREATE TABLE items (id INTEGER PRIMARY KEY, category INTEGER NOT NULL,
                    section INTEGER NOT NULL, available INTEGER NOT NULL);
CREATE INDEX category_lookup ON items(category);
CREATE INDEX section_lookup ON items(section);
""")
db.executemany("INSERT INTO items VALUES (?, ?, ?, ?)",
    ((i, (i*37+i//19)%PERMIT_PREFIX_SPACE, (i*13+i//31)%ZONE_SPACE, int(i%7!=0))
     for i in range(TICKET_SPACE) if i%5!=0))
db.commit()


@app.get("/healthz")
async def health():
    return {"status":"ok","service":"catalog"}


@app.get("/catalog/items/{item_id}")
async def item(item_id: int):
    result = db.execute("SELECT id, category, section, available FROM items WHERE id=?", (item_id,)).fetchone()
    if result is None:
        raise HTTPException(404,"catalog item not found")
    return dict(zip(("item_id","category","section","available"),result))


@app.get("/catalog/groups/{prefix}")
async def group(prefix: str):
    prefix = prefix.upper()
    if len(prefix)!=2 or any(c not in ALPHABET for c in prefix):
        raise HTTPException(422,"invalid catalog group")
    category = ALPHABET.index(prefix[0])*36+ALPHABET.index(prefix[1])
    count, available = db.execute("SELECT COUNT(*), COALESCE(SUM(available),0) FROM items WHERE category=?", (category,)).fetchone()
    return {"prefix":prefix,"count":count,"available_items":available}


@app.get("/catalog/sections/{section_id}")
async def section(section_id: int, view: str = Query(default="summary",pattern="^(summary|diagnostic)$")):
    if not 0 <= section_id < ZONE_SPACE:
        raise HTTPException(404,"catalog section not found")
    count, available = db.execute("SELECT COUNT(*), COALESCE(SUM(available),0) FROM items WHERE section=?", (section_id,)).fetchone()
    data = {"section_id":section_id,"item_count":count,"available_items":available}
    if view == "diagnostic":
        data["catalog_schema_version"] = 1
    return data
