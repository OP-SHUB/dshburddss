# -*- coding: utf-8 -*-
"""server.py — FP//FORGE dashboard-only fingerprint broker (Vercel-ready).

Five-file package:

    server.py     this FastAPI app (also the Vercel entrypoint)
    index.html    dashboard markup
    ui.css        dashboard stylesheet
    requirements.txt
    vercel.json   routes every request to server.py

A separate generator (`fingerprint_gen.py --send-url .../api/send`) pushes
fresh identities here; this process stores them FIFO and hands them to
vmbackup / the bot via `/api/fingerprint`. No account checking here.

Run it (Render ignores `vercel.json`, so use one of these):

    python server.py                          # binds 0.0.0.0:8796
    PORT=10000 python server.py               # Render / any PaaS
    uvicorn server:app --host 0.0.0.0 --port $PORT

On Render: root directory = this folder, build = `pip install -r
requirements.txt`, start = `python server.py`. Set `FP_SERVER_TOKEN` to
protect the API and `UPSTASH_REDIS_REST_URL` + `UPSTASH_REDIS_REST_TOKEN`
so every instance shares one queue.

Routes (both `/api/...` and bare aliases work):

    GET  /                 dashboard shell (public)
    GET  /ui.css           dashboard stylesheet (public)
    GET  /api/info         JSON service map
    GET  /api/health       build, uptime, queue stats
    GET  /api/bases        base keys currently queued
    POST /api/send         generator pushes identities here
    GET  /api/fingerprints peek queued identities (non-destructive)
    GET|POST /api/fingerprint  claim identities (FIFO, destructive)
    GET  /api/stream       SSE feed of recent identities

Auth: when `FP_SERVER_TOKEN` is set, send it as `Authorization: Bearer <t>`,
`X-API-Token: <t>` or `?token=<t>`. The dashboard shell is always public.

Shared state: Vercel Functions are multi-instance, so set
`UPSTASH_REDIS_REST_URL` + `UPSTASH_REDIS_REST_TOKEN` for a real deployment.
Without them the queue is in-memory and only correct for one process.
"""
import hmac
import json
import os
import threading
import time
import urllib.request
from collections import deque

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response

START = time.time()
HERE = os.path.dirname(os.path.abspath(__file__))
MAX_BATCH = int(os.environ.get("FP_MAX_BATCH", "5000") or 5000)
TOKEN = (os.environ.get("FP_SERVER_TOKEN") or "").strip()


# ── stores ─────────────────────────────────────────────────────────────────
class MemoryStore(object):
    kind = "memory"

    def __init__(self, maxlen=200000):
        self._lock = threading.Lock()
        self._items = deque(maxlen=maxlen)
        self.received = 0

    def add(self, items):
        with self._lock:
            for it in items:
                self._items.append(it)
                self.received += 1
        return len(items)

    def take(self, n, base=None):
        out = []
        with self._lock:
            if base:
                for it in list(self._items):
                    if len(out) >= n:
                        break
                    if it.get("base") == base:
                        self._items.remove(it)
                        out.append(it)
            else:
                for _ in range(min(n, len(self._items))):
                    out.append(self._items.popleft())
        return out

    def peek(self, limit, base=None):
        with self._lock:
            items = list(self._items)
        if base:
            items = [it for it in items if it.get("base") == base]
        return list(reversed(items[-limit:]))

    def bases(self):
        with self._lock:
            return sorted({it.get("base") for it in self._items
                           if it.get("base")})

    def total(self):
        with self._lock:
            return self.received

    def __len__(self):
        with self._lock:
            return len(self._items)


class UpstashStore(object):
    """Redis-list store over Upstash's HTTP REST API (no SDK needed)."""

    kind = "upstash"

    def __init__(self, url, token, key=None, maxlen=200000):
        self.url = url.rstrip("/")
        self.token = token
        self.key = key or os.environ.get("FP_STORE_KEY", "fp:queue")
        self.maxlen = maxlen

    def _cmd(self, *args):
        data = json.dumps([str(a) for a in args]).encode("utf-8")
        req = urllib.request.Request(
            self.url, data=data, method="POST",
            headers={"Authorization": "Bearer " + self.token,
                     "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as r:
            obj = json.loads(r.read().decode("utf-8"))
        if obj.get("error"):
            raise RuntimeError("upstash: %s" % obj["error"])
        return obj.get("result")

    def add(self, items):
        if not items:
            return 0
        payload = [json.dumps(it) for it in items]
        self._cmd("LPUSH", self.key, *payload)
        self._cmd("LTRIM", self.key, 0, self.maxlen - 1)
        self._cmd("INCRBY", self.key + ":received", str(len(items)))
        bases = sorted({it.get("base") for it in items if it.get("base")})
        if bases:
            self._cmd("SADD", self.key + ":bases", *bases)
        return len(items)

    def take(self, n, base=None):
        n = max(0, int(n))
        if n == 0:
            return []
        if not base:
            out = []
            for _ in range(n):
                raw = self._cmd("RPOP", self.key)
                if raw is None:
                    break
                try:
                    out.append(json.loads(raw))
                except Exception:
                    continue
            return out
        # Base-scoped claim: scan oldest-first and remove matches, instead of
        # discarding non-matching identities.
        raw = self._cmd("LRANGE", self.key, 0, -1) or []
        out, removed = [], []
        for s in reversed(raw):
            try:
                it = json.loads(s)
            except Exception:
                continue
            if it.get("base") == base:
                out.append(it)
                removed.append(s)
                if len(out) >= n:
                    break
        for s in removed:
            self._cmd("LREM", self.key, -1, s)
        return out

    def peek(self, limit, base=None):
        raw = self._cmd("LRANGE", self.key, 0, max(0, int(limit) - 1)) or []
        out = []
        for s in raw:
            try:
                it = json.loads(s)
            except Exception:
                continue
            if base and it.get("base") != base:
                continue
            out.append(it)
        return out

    def bases(self):
        raw = self._cmd("SMEMBERS", self.key + ":bases") or []
        return sorted(str(b) for b in raw if b)

    def total(self):
        try:
            return int(self._cmd("GET", self.key + ":received") or 0)
        except Exception:
            return 0

    def __len__(self):
        try:
            return int(self._cmd("LLEN", self.key) or 0)
        except Exception:
            return 0


def make_store():
    url = os.environ.get("UPSTASH_REDIS_REST_URL")
    tok = os.environ.get("UPSTASH_REDIS_REST_TOKEN")
    if url and tok:
        return UpstashStore(url, tok)
    return MemoryStore()


STORE = make_store()


# ── helpers ────────────────────────────────────────────────────────────────
def authorized(headers, query):
    if not TOKEN:
        return True
    auth = (headers.get("authorization", "") or "")
    if auth.lower().startswith("bearer "):
        if hmac.compare_digest(auth[7:].strip(), TOKEN):
            return True
    if hmac.compare_digest(headers.get("x-api-token", "") or "", TOKEN):
        return True
    q = query.get("token")
    if isinstance(q, (list, tuple)):
        q = q[0] if q else ""
    return bool(q) and hmac.compare_digest(str(q), TOKEN)


def _one(query, name, default=None):
    v = query.get(name, default)
    if isinstance(v, (list, tuple)):
        return v[0] if v else default
    return v if v is not None else default


def _qint(query, name, default, lo, hi):
    try:
        v = int(_one(query, name, default))
    except (TypeError, ValueError):
        v = default
    return max(lo, min(hi, v))


def _json(status, obj):
    body = json.dumps(obj, indent=2, default=str).encode("utf-8")
    return status, {"content-type": "application/json; charset=utf-8",
                    "cache-control": "no-store"}, body


def _read_file(name):
    for cand in (os.path.join(HERE, name),
                 os.path.join(HERE, "public", name)):
        try:
            with open(cand, "rb") as f:
                return f.read()
        except OSError:
            continue
    return None


def _load_body(body):
    if not body:
        return {}
    try:
        return json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise ValueError("invalid JSON body")


def _clean(items):
    return [it for it in items
            if isinstance(it, dict) and (it.get("key") or it.get("base"))]


def _sse(event, obj):
    return "event: %s\ndata: %s\n\n" % (event, json.dumps(obj, default=str))


# ── endpoint logic ─────────────────────────────────────────────────────────
def _service_map():
    return {
        "service": "fp_forge",
        "mode": "dashboard-only",
        "build": "fp-forge",
        "dashboard": "/",
        "store": STORE.kind,
        "endpoints": {
            "GET /": "HTML dashboard (public shell)",
            "GET /ui.css": "dashboard stylesheet (public)",
            "GET /api/info": "this JSON service map",
            "GET /api/health": "build, uptime, queue/pool stats",
            "GET /api/bases": "base keys present in the queue",
            "POST /api/send": "generator pushes identities (token required)",
            "GET /api/fingerprints?limit=&base=": "peek queued identities",
            "GET|POST /api/fingerprint?count=&base=": "claim identities",
            "GET /api/stream?count=&interval=&base=": "SSE recent identities",
        },
    }


def _health():
    bases = STORE.bases()
    total = STORE.total()
    queued = len(STORE)
    return {
        "ok": True,
        "mode": "dashboard",
        "build": "fp-forge",
        "uptime_s": round(time.time() - START, 2),
        "fingerprints_emitted": total,
        "identity_pool": queued,
        "received": {"total": total, "queued": queued},
        "pool": {"bases": len(bases), "healthy": len(bases)},
        "store": STORE.kind,
        "auth": "token" if TOKEN else "none",
    }


def _bases(query):
    bases = STORE.bases()
    return {"count": len(bases), "bases": bases, "source": STORE.kind}


def _fingerprints(query):
    limit = _qint(query, "limit", 100, 1, MAX_BATCH)
    base = (_one(query, "base") or "").strip() or None
    fps = STORE.peek(limit, base=base)
    return {"count": len(fps), "limit": limit, "queued": len(STORE),
            "fingerprints": fps, "source": STORE.kind}


def _claim(query, body):
    obj = _load_body(body)
    count = _qint(query, "count", 1, 1, MAX_BATCH)
    base = (_one(query, "base") or "").strip() or None
    if isinstance(obj, dict):
        try:
            count = max(1, min(int(obj.get("count", count)), MAX_BATCH))
        except (TypeError, ValueError):
            count = 1
        base = (obj.get("base") or base or "").strip() or None
    fps = STORE.take(count, base=base)
    return {"count": len(fps), "fingerprints": fps, "queued": len(STORE),
            "source": STORE.kind}


def _send(body):
    obj = _load_body(body)
    if isinstance(obj, list):
        items = obj
    elif isinstance(obj, dict):
        items = obj.get("fingerprints", obj.get("fps"))
        if items is None:
            items = obj.get("items", obj.get("batch"))
        if items is None:
            items = [obj] if ("key" in obj or "base" in obj) else []
    else:
        items = []
    if isinstance(items, dict):
        items = [items]
    if not isinstance(items, list):
        raise ValueError("send expects a list of fingerprints")
    if len(items) > MAX_BATCH:
        raise ValueError("too many fingerprints (max %d)" % MAX_BATCH)
    clean = _clean(items)
    if not clean:
        raise ValueError("no valid fingerprints in payload")
    STORE.add(clean)
    return {"ok": True, "received": len(clean), "queued": len(STORE),
            "total": STORE.total()}


def dispatch(op, method, query, headers, body):
    op = (op or "info").strip("/").lower()
    if op in ("", "root", "index"):
        data = _read_file("index.html")
        if data is None:
            return _json(500, {"error": "index.html missing"})
        return 200, {"content-type": "text/html; charset=utf-8"}, data
    if op in ("css", "ui.css"):
        data = _read_file("ui.css")
        if data is None:
            return _json(500, {"error": "ui.css missing"})
        return 200, {"content-type": "text/css; charset=utf-8"}, data
    if op in ("favicon", "favicon.ico"):
        return 204, {"content-type": "image/x-icon"}, b""
    if not authorized(headers, query):
        return _json(401, {"error": "unauthorized"})
    try:
        if op in ("info", "api"):
            return _json(200, _service_map())
        if op == "health":
            return _json(200, _health())
        if op == "bases":
            return _json(200, _bases(query))
        if op == "fingerprints":
            return _json(200, _fingerprints(query))
        if op in ("fingerprint", "claim"):
            return _json(200, _claim(query, body))
        if op == "send":
            return _json(200, _send(body))
        return _json(404, {"error": "not found", "op": op})
    except ValueError as e:
        return _json(400, {"error": str(e)})
    except Exception as e:
        return _json(500, {"error": "%s: %s" % (type(e).__name__,
                                               str(e)[:300])})


def stream_response(query, headers):
    from fastapi.responses import PlainTextResponse, StreamingResponse

    if not authorized(headers, query):
        return PlainTextResponse('{"error":"unauthorized"}', status_code=401,
                                 media_type="application/json")

    base = (_one(query, "base") or "").strip() or None
    count = _qint(query, "count", 0, 0, MAX_BATCH)
    interval = max(0.0, float(_one(query, "interval", 0.5) or 0.0))

    async def gen():
        import asyncio
        seen = set()
        sent = 0
        yield _sse("open", {"build": "fp-forge", "count": count,
                            "base": base, "interval": interval,
                            "store": STORE.kind})
        while count == 0 or sent < count:
            items = STORE.peek(200, base=base)
            for fp in reversed(items):
                sig = (fp.get("key"), tuple(fp.get("sig_order") or ()),
                       fp.get("user_agent"))
                if sig in seen:
                    continue
                seen.add(sig)
                sent += 1
                yield _sse("fingerprint", {"seq": sent, "fingerprint": fp})
                if count and sent >= count:
                    break
            if len(seen) > 5000:
                seen.clear()
            if count and sent >= count:
                break
            await asyncio.sleep(interval)
        yield _sse("done", {"emitted": sent, "queued": len(STORE)})

    return StreamingResponse(
        gen(), media_type="text/event-stream",
        headers={"cache-control": "no-cache, no-store",
                 "x-accel-buffering": "no"})


# ── FastAPI app (Vercel entrypoint = `app`) ────────────────────────────────
app = FastAPI(title="FP//FORGE", docs_url=None, redoc_url=None,
              openapi_url=None)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)

_STATIC = {"": "index", "dashboard": "index", "index.html": "index",
           "ui.css": "css", "css": "css", "fingerprint_ui.css": "css",
           "favicon.ico": "favicon", "favicon": "favicon"}


def _op_for(raw):
    raw = (raw or "").strip("/")
    if raw in _STATIC:
        return _STATIC[raw]
    if raw == "api":
        return "info"
    if raw.startswith("api/"):
        raw = raw[4:]
    return raw or "info"


@app.api_route("/{full_path:path}",
               methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"])
async def broker(full_path: str, request: Request):
    op = _op_for(full_path)
    query = dict(request.query_params)
    headers = dict(request.headers)

    if op == "stream":
        return stream_response(query, headers)
    if op in ("index", "css", "favicon"):
        status, hdrs, data = dispatch(op, request.method, query, headers, b"")
        return Response(content=data, status_code=status, headers=hdrs)

    body = await request.body()
    status, hdrs, data = dispatch(op, request.method, query, headers, body)
    return Response(content=data, status_code=status, headers=hdrs)


if __name__ == "__main__":  # pragma: no cover - local/Render entrypoint
    # Render (and most PaaS hosts) inject $PORT and require binding 0.0.0.0.
    # Locally this still works: defaults to 0.0.0.0:8796.
    import uvicorn

    host = (os.environ.get("FP_HOST") or "0.0.0.0").strip()
    port = int(os.environ.get("PORT") or os.environ.get("FP_PORT") or "8796")
    print("[fp_forge] listening on http://%s:%d" % (host, port), flush=True)
    uvicorn.run(app, host=host, port=port, log_level="info")
