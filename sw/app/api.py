"""REST API: olaylari arayuze / mobil uygulamaya sunar.

Calistir : uvicorn api:app --app-dir sw/app --host 0.0.0.0 --port 8000
Dokuman  : http://localhost:8000/docs   (FastAPI otomatik uretir, tarayicidan denenebilir)
"""
from fastapi import FastAPI, HTTPException

import store

app = FastAPI(title="Data Diode Anomali API", version="0.1")
db = store.connect()


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/events")
def events(limit: int = 50, kind: str | None = None, after_id: int = 0):
    """Son olaylar (yeniden eskiye). after_id: mobil uygulama 'bundan sonra yeni ne var?' diye sorar."""
    return store.list_events(db, min(limit, 500), kind, after_id)


@app.get("/events/{event_id}")
def event(event_id: int):
    ev = store.get_event(db, event_id)
    if ev is None:
        raise HTTPException(404, "olay bulunamadi")
    return ev


@app.get("/stats")
def stats():
    return store.stats(db)
