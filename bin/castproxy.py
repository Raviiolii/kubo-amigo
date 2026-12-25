#!/usr/bin/env python3
"""castproxy - make HLS the dongle refuses play anyway.

The Chromecast's Default Media Receiver plays plain HLS (DW, France 24) but
rejeits AES-128 playlists (Pluto): it fetches the master and the variant four
times and gives up. This proxy fetches with a browser UA, rewrites playlists so
every variant/segment comes back here, and decrypts AES-128 segments on the fly
so the receiver only ever sees plain MPEG-TS.

    /h/x.m3u8?u=<playlist>   playlist (rewritten)
    /p/x.ts?u=<url>          raw bytes (also .mp4/.ts/.aac, Range passthrough)
    /s/x.ts?u=<seg>&k=<key>&iv=<hex>   decrypted segment
    /probe?u=<url>           what is this link? (JSON: tipo, estado, bytes)
    /health

Cualquier lista puede llevar `&r=<referer>&ua=<user-agent>`: muchos CDN
solo sirven si el Referer es el del sitio que las publica. Los hijos heredan
esas cabeceras, así que un enlace pegado basta para que funcione todo el HLS.

v4 — read-ahead: los hosts espejo (fratitalite/vidlink y familia) se traban
segundos o entregan más lento que el realtime; si el receiver espera al
upstream, el buffer muere y la TV muestra el pantallazo de casting. El proxy
ahora mantiene una ventana de segmentos futuros descargados en RAM: cuando la
TV pide el segmento i, los i+1..i+N ya van en camino. Un atasco breve del CDN
deja de ser visible.
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import re
import threading
import time
import zlib
import sys
import urllib.parse
import urllib.request
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)
PASS_HEADERS = ("Content-Type", "Content-Length", "Content-Range", "Accept-Ranges")
URI_ATTR = re.compile(r'URI="([^"]+)"')
IV_ATTR = re.compile(r"IV=0x([0-9a-fA-F]+)")
KEYS: dict[str, bytes] = {}

# -- read-ahead cache ------------------------------------------------------
SEG_MAX = 12 * 1024 * 1024      # segmentos de más de esto no se cachean
WINDOW = 12                     # v5.9 (pedido del dueño): buffer NORMAL de ~2 min
                                # por delante del playhead — NO precargar el
                                # episodio entero, que eso ya es descargárselo
TTL = 3600.0                    # vida de la cache: un capítulo entero de aire
_budget = 150 * 1024 * 1024     # v5.9: RAM de buffer razonable (2-3 min de aire),
                                # no el episodio entero
_cache: "OrderedDict[str, tuple[float, bytes]]" = OrderedDict()
_inflight: set[str] = set()
_lock = threading.Lock()
_sem = threading.BoundedSemaphore(3)   # 3 conexiones: las suficientes para cazar
# cada racha de velocidad del mirror sin partirse el cupo entre demasiadas
# plan de lista: seg upstream -> (plan_key, indice); plan -> lista + cabeceras
_plans: "OrderedDict[str, list[tuple[str, str | None, str | None]]]" = OrderedDict()
_ctx: dict[str, dict] = {}
_index: dict[str, tuple[str, int]] = {}
_seen: set[str] = set()  # URL que la TV ya pidió (TTL solo a ellas)
# v5.3: playlist CONGELADO por title-key. El Chromecast re-ancla el buffer porque
# cada /h/x.m3u8 es un manifiesto distinto con tokens distintos; con /v/<k>/ la
# lista es SIEMPRE idéntica (VOD real): media-sequence 0, ENDLIST, segmentos por
# índice ESTABLE. Mismo k = mismo playlist, aunque la fuente cambie de servidor.
_FROZEN: "OrderedDict[str, dict]" = OrderedDict()      # k -> {"plan": [...], "m3u8": bytes}
# v5.1: mp4 PROGRESIVOS (voe/lookmovie .mp4) — la TV los pide por Range y el
# mirror la deja seca a ratos. Descargamos el archivo completo a disco en
# paralelo; en cuanto el fichero va por delante del puntero de la TV, los
# Range se sirven LOCALS: el colapso del mirror deja de existir.
CACHE_DIR = os.environ.get("CAST_CACHE", "/var/tmp/castcache")
_FILES: "OrderedDict[str, dict]" = OrderedDict()   # url -> {path,size,have,done,started}
_pos: dict[str, int] = {}      # plan -> último índice que pidió la TV
_last: dict[str, float] = {}   # plan -> actividad reciente (para saber cuál vive)


def _cached(url: str) -> bytes | None:
    with _lock:
        hit = _cache.get(url)
        if not hit:
            return None
        ts, data = hit
        if time.time() - ts > TTL:
            _cache.pop(url, None)
            return None
        _cache.move_to_end(url)
        return data


def _put(url: str, data: bytes) -> None:
    if len(data) > SEG_MAX:
        return
    with _lock:
        _cache[url] = (time.time(), data)
        _cache.move_to_end(url)
        used = sum(len(d) for _, d in _cache.values())
        while used > _budget and len(_cache) > 1:
            _old, (_ts, blob) = _cache.popitem(last=False)
            used -= len(blob)


def _prefetch(url: str, referer: str | None, ua: str | None, key: str | None) -> None:
    with _lock:
        if url in _cache or url in _inflight:
            return
        _inflight.add(url)

    def work():
        with _sem:
            try:
                req = urllib.request.Request(
                    url,
                    headers={
                        "User-Agent": ua or UA,
                        "Accept": "*/*",
                        "Accept-Encoding": "identity",
                    },
                )
                if referer:
                    req.add_header("Referer", referer)
                with urllib.request.urlopen(req, timeout=45) as r:
                    data = r.read()
                _put(url, data)
                if key:  # adelanta también la llave AES
                    if key not in KEYS:
                        try:
                            kreq = urllib.request.Request(
                                key,
                                headers={
                                    "User-Agent": ua or UA,
                                    "Referer": referer or "",
                                    "Accept": "*/*",
                                },
                            )
                            with urllib.request.urlopen(kreq, timeout=20) as kr:
                                KEYS[key] = kr.read()
                        except Exception:  # noqa: BLE001
                            pass
            except Exception as exc:  # noqa: BLE001
                sys.stderr.write(
                    f"[proxy] prefetch perdido ({type(exc).__name__}): {url[:110]}\n")
            finally:
                with _lock:
                    _inflight.discard(url)

    threading.Thread(target=work, daemon=True).start()


def _ahead(seg_url: str, referer: str | None, ua: str | None) -> None:
    """El receiver pidió seg_url: apunta hasta dónde va la tele y marca vida."""
    with _lock:
        info = _index.get(seg_url)
        if info is None:
            # segmentos del playlist congelado: se buscan EN el plan del key
            parts = seg_url.split("/")
            if len(parts) > 3 and "/v/" in seg_url or parts[1:2] == ["v"]:
                try:
                    k = parts[3]
                    n = int(parts[-1].split(".")[0])
                except (ValueError, IndexError):
                    return
                ent = _FROZEN.get(k)
                if not ent or n >= len(ent["plan"]):
                    return
                info = (ent.get("manifest") or k, n)
            else:
                return
        pk, i = info
        _pos[pk] = i
        _last[pk] = time.time()
        _seen.add(seg_url)


def _expired(url: str) -> bool:
    """TTL solo afecta a lo que la TV YA pidió (lo visto). El aire fresco del
    filler puede vivir horas: si venciera por reloj, el filler se re-descargaba
    a sí mismo cada TTL (94 inflight eternos, medido 19-dic).
    LLAMAR CON _lock TOMADO (lo usa _filler dentro de su sección crítica)."""
    if url not in _seen:
        return False
    hit = _cache.get(url)
    if not hit:
        return False
    return time.time() - hit[0] > TTL


def _filler() -> None:
    """Hilo único: en cada ronda empuja el plan activo hacia delante TODO lo que
    pueda (no solo una ventana). El mirror da ráfagas rápidas intercaladas con
    atranques: cuantos más segmentos futuros tengamos en RAM, menos probabilidades
    de que un atranque largo vacíe el buffer de la TV. El 'nunca se para'."""
    while True:
        time.sleep(2)
        now = time.time()
        batch: list[tuple[str, str | None, str | None]] = []
        with _lock:
            act = [(pk, p) for pk, p in _plans.items() if now - _last.get(pk, 0) < 240]
            for dead in [pk for pk, ts in _last.items() if now - ts > 600]:
                _last.pop(dead, None)
                _pos.pop(dead, None)
            # al plan más adelantado (mayor i pedido) le toca primero
            act.sort(key=lambda x: _last.get(x[0], 0), reverse=True)
            for pk, plan in act[:1]:
                i = _pos.get(pk, -1)
                ctx = _ctx.get(pk) or {}
                for u, k, _iv in plan[i + 1: i + 1 + WINDOW]:
                    if u not in _cache and u not in _inflight and not _expired(u):
                        batch.append((u, ctx.get("r"), ctx.get("ua"), k))
        # tope de 12/round: cada prefetch abre thread; con sem 3 eso ya satura
        # la ráfaga del mirror sin encolar cientos de conexiones fantasma
        # backpressure: si ya hay 12 descargas en vuelo el mirror está colgado y
        # encolar más solo encharca (129 threads esperando = medido 19-dic)
        infl = len(_inflight)
        for u, r, ua, k in batch[:max(0, WINDOW - infl)]:
            _prefetch(u, r, ua, k)


def _file_worker(target: str, referer: str | None, ua: str | None) -> None:
    """Descarga el mp4 COMPLETO a disco (una conexión dedicada, con reintentos).
    Corre delante del puntero de la TV; cuando lo alcanza, todo es local."""
    info = _FILES.get(target)
    if not info:
        return
    try:
        req = urllib.request.Request(
            target,
            headers={"User-Agent": ua or UA, "Accept": "*/*",
                     "Accept-Encoding": "identity"},
        )
        if referer:
            req.add_header("Referer", referer)
        with urllib.request.urlopen(req, timeout=45) as r:
            cl = r.headers.get("Content-Length")
            if not cl:
                info["err"] = True
                return
            info["size"] = int(cl)
            if info["size"] > 2_200_000_000 or _disk_free() < info["size"] + 2e9:
                info["err"] = True
                return
            with open(info["path"], "wb") as f:
                while True:
                    chunk = r.read(262_144)
                    if not chunk:
                        break
                    f.write(chunk)
                    with _lock:
                        info["have"] += len(chunk)
        with _lock:
            if info["have"] == info["size"]:
                done = info["path"] + ".ok"
                os.replace(info["path"], done)
                info["path"] = done
                info["done"] = True
            else:
                info["err"] = True
    except Exception:  # noqa: BLE001
        info["err"] = True


def _disk_free() -> float:
    try:
        return os.statvfs(CACHE_DIR).f_bavail * os.statvfs(CACHE_DIR).f_frsize
    except OSError:
        return 0.0


def _file_touch(target: str, referer: str | None, ua: str | None) -> dict | None:
    """Devuelve el estado del fichero; arranca el descargador si no existe."""
    with _lock:
        info = _FILES.get(target)
        if info and not info.get("err"):
            _FILES.move_to_end(target)
            return info
        if info:  # roto antes: no reintentar en cada request
            return None
        os.makedirs(CACHE_DIR, exist_ok=True)
        while len(_FILES) >= 3:
            _old_u, old = _FILES.popitem(last=False)
            try:
                os.unlink(old["path"])
            except OSError:
                pass
        import hashlib
        h = hashlib.sha1(target.encode()).hexdigest()[:16]
        info = {"path": f"{CACHE_DIR}/{h}.part", "size": None, "have": 0,
                "done": False, "err": False, "started": time.time()}
        _FILES[target] = info
        threading.Thread(target=_file_worker, args=(target, referer, ua),
                         daemon=True).start()
        return info


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    # zombie-proof (medido 21-dic): si la TV muere a mitad de conexión el write
    # se queda colgado ETERNO (Recv-Q 343 KB, plan huérfano y filler parado);
    # con timeout la conexión podrida se corta sola y el hilo muere
    timeout = 60
    server_version = "castproxy/4"

    def log_message(self, fmt, *args):
        sys.stderr.write("%s %s\n" % (self.address_string(), fmt % args))

    # -- plumbing --------------------------------------------------------
    def _base(self) -> str:
        return "http://" + (self.headers.get("Host") or "127.0.0.1")

    def _fetch(self, url: str, timeout: float = 30):
        ua = getattr(self, "_ua", None) or UA
        req = urllib.request.Request(
            url, headers={"User-Agent": ua, "Accept": "*/*", "Accept-Encoding": "identity"}
        )
        ref = getattr(self, "_referer", None)
        if ref:
            req.add_header("Referer", ref)
        rng = self.headers.get("Range")
        if rng:
            req.add_header("Range", rng)
        return urllib.request.urlopen(req, timeout=timeout)

    def _fetch_retry(self, url: str):
        """Reintento con timeouts escalonados: absorbe pausas del host espejo
        para que el receiver jamás vea el 502."""
        last: Exception | None = None
        for i, tmo in enumerate((12, 25, 45)):
            try:
                return self._fetch(url, timeout=tmo)
            except Exception as exc:  # noqa: BLE001
                last = exc
                if i < 2:
                    sys.stderr.write(
                        f"[proxy] retry {i + 1} tras {type(exc).__name__}: {url[:110]}\n")
                    time.sleep(1 + i * 2)
        raise last if last else RuntimeError(url)

    def _extra(self) -> str:
        """Las cabeceras de origen viajan en la URL para que los hijos las hereden."""
        out = ""
        ref = getattr(self, "_referer", None)
        ua = getattr(self, "_ua", None)
        if ref:
            out += "&r=" + urllib.parse.quote(ref, safe="")
        if ua:
            out += "&ua=" + urllib.parse.quote(ua, safe="")
        return out

    def _cors(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Expose-Headers", "Content-Length, Content-Range, Accept-Ranges")
        self.send_header("Accept-Ranges", "bytes")

    def _send_bytes(self, payload: bytes, ctype: str, code: int = 200,
                    no_cache: bool = False):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        if no_cache:
            self.send_header("Cache-Control", "no-cache")
        self._cors()
        self.end_headers()
        try:
            self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True

    # -- playlist rewriting ----------------------------------------------
    def _master_link(self, url: str) -> str:
        quoted = urllib.parse.quote(url, safe="")
        if url.split("?")[0].lower().endswith((".m3u8", ".txt")):
            return f"{self._base()}/h/x.m3u8?u={quoted}{self._extra()}"
        ext = url.split("?")[0].rsplit(".", 1)[-1].lower()
        ext = ext if ext.isalnum() and len(ext) <= 4 else "bin"
        return f"{self._base()}/p/x.{ext}?u={quoted}{self._extra()}"

    def _rewrite_master(self, lines: list[str], base_url: str) -> str:
        out = []
        for line in lines:
            if line.startswith("#EXT-X-MEDIA") and 'TYPE=SUBTITLES' in line:
                # El Default Media Receiver pide el subtítulo y si no lo entiende
                # tira el stream completo (LOAD_FAILED). Sin subtítulos sí jala.
                continue
            if line.startswith("#"):
                if 'SUBTITLES="' in line:
                    line = re.sub(r',?\s*SUBTITLES="[^"]*"', "", line)
                    line = re.sub(r",{2,}", ",", line).rstrip(", ")
                if 'URI="' in line:
                    line = URI_ATTR.sub(
                        lambda m: 'URI="%s"' % self._master_link(urllib.parse.urljoin(base_url, m.group(1))),
                        line,
                    )
                out.append(line)
            else:
                out.append(self._master_link(urllib.parse.urljoin(base_url, line)))
        return "\n".join(out) + "\n"

    def _collect_plan(self, text: str, base_url: str, sink: list) -> None:
        """Extrae [(seg_url, key_url|None, iv|None), ...] de un media playlist."""
        ku: str | None = None
        iv: str | None = None
        for line in [ln.strip() for ln in text.splitlines() if ln.strip()]:
            if line.startswith("#EXT-X-KEY"):
                m = re.search(r"METHOD=([A-Z0-9-]+)", line)
                if not m or m.group(1) == "NONE":
                    ku, iv = None, None
                else:
                    um = URI_ATTR.search(line)
                    im = IV_ATTR.search(line)
                    ku = urllib.parse.urljoin(base_url, um.group(1)) if um else None
                    iv = im.group(1) if im else None
                continue
            if line.startswith("#"):
                continue
            sink.append((urllib.parse.urljoin(base_url, line), ku, iv))

    def _serve_segment(self, target: str) -> None:
        """Rutina de segmento: cache -> esperar inflight -> fetch con ladder."""
        _ahead(target, self._referer, self._ua)
        hit = _cached(target)
        if hit is None:
            with _lock:
                esperando = target in _inflight
            if esperando:
                for _ in range(75):
                    time.sleep(0.4)
                    hit = _cached(target)
                    if hit is not None:
                        break
                    with _lock:
                        if target not in _inflight:
                            break
        if hit is not None:
            self._send_bytes(hit, "video/mp2t")
            return
        try:
            with self._fetch_retry(target) as r:
                data = r.read()
        except Exception as exc:  # noqa: BLE001
            self.send_error(502, f"upstream: {exc}")
            return
        _put(target, data)
        self._send_bytes(data, "video/mp2t")

    def _rewrite_media(self, lines: list[str], base_url: str) -> str:
        out: list[str] = []
        key_url: str | None = None
        iv_hex: str | None = None
        plan: list[tuple[str, str | None, str | None]] = []
        for line in lines:
            if line.startswith("#EXT-X-KEY"):
                method = re.search(r"METHOD=([A-Z0-9-]+)", line)
                method = method.group(1) if method else "NONE"
                if method == "NONE":
                    key_url, iv_hex = None, None
                else:
                    m = URI_ATTR.search(line)
                    iv = IV_ATTR.search(line)
                    key_url = urllib.parse.urljoin(base_url, m.group(1)) if m else None
                    iv_hex = iv.group(1) if iv else None
                continue  # the receiver must never see EXT-X-KEY
            if line.startswith("#EXT-X-MAP"):
                out.append(
                    URI_ATTR.sub(
                        lambda m: 'URI="%s"'
                        % self._master_link(urllib.parse.urljoin(base_url, m.group(1))),
                        line,
                    )
                )
                continue
            if line.startswith("#"):
                out.append(line)
                continue
            seg = urllib.parse.urljoin(base_url, line)
            plan.append((seg, key_url, iv_hex))
            quoted = urllib.parse.quote(seg, safe="")
            if key_url:
                kq = urllib.parse.quote(key_url, safe="")
                suffix = f"&iv={iv_hex}" if iv_hex else ""
                out.append(f"{self._base()}/s/x.ts?u={quoted}&k={kq}{suffix}{self._extra()}")
            else:
                out.append(f"{self._base()}/p/x.ts?u={quoted}{self._extra()}")
        # v5.3 plan registry (el playlist CONGELADO se arma desde aquí)
        with _lock:
            _plans[base_url] = plan
            _plans.move_to_end(base_url)
            _ctx[base_url] = {"r": getattr(self, "_referer", None),
                              "ua": getattr(self, "_ua", None)}
            while len(_plans) > 6:
                old, _p = _plans.popitem(last=False)
                _ctx.pop(old, None)
                _pos.pop(old, None)
                _last.pop(old, None)
            for i2, (u, _k, _iv) in enumerate(plan):
                _index[u] = (base_url, i2)
            if len(_index) > 20000:
                keep = set(_plans)
                _index.clear()
                for pk, pl in _plans.items():
                    for i2, (u, _k, _iv) in enumerate(pl):
                        if pk in keep:
                            _index[u] = (pk, i2)
        # v5: el hilo _filler arranca cuando la TV pide el 1er segmento del plan
        with _lock:
            _last[base_url] = time.time()
        return "\n".join(out) + "\n"


    def _rewrite(self, text: str, base_url: str) -> str:
        lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
        if any(ln.startswith("#EXTINF") for ln in lines):
            return self._rewrite_media(lines, base_url)
        return self._rewrite_master(lines, base_url)

    # -- routes ----------------------------------------------------------
    def do_HEAD(self):
        self._serve(body=False)

    def do_GET(self):
        self._serve(body=True)

    def _serve(self, body: bool):
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)

        self._referer = qs.get("r", [None])[0]
        self._ua = qs.get("ua", [None])[0]

        if parsed.path == "/health":
            self._send_bytes(b"ok\n", "text/plain")
            return
        if parsed.path == "/stats":
            now = time.time()
            with _lock:
                stats = {
                    "cache": len(_cache),
                    "cacheMB": round(sum(len(d) for _, d in _cache.values()) / 1e6, 1),
                    "inflight": len(_inflight),
                    "files": {k[-52:]: {"haveMB": round(v["have"] / 1e6, 1),
                                         "sizeMB": round((v["size"] or 0) / 1e6, 1),
                                         "done": v["done"], "err": v["err"]}
                              for k, v in _FILES.items()},
                    "plans": {
                        pk[-58:]: {"i": _pos.get(pk, -1), "n": len(pl),
                                    "age": round(now - _last.get(pk, 0), 1),
                                    "cached_ahead": sum(
                                        1 for u, _k, _iv in pl[_pos.get(pk, -1) + 1:]
                                        if u in _cache)}
                        for pk, pl in _plans.items()},
                }
            self._send_bytes(json.dumps(stats).encode(), "application/json")
            return
        if parsed.path == "/probe":
            target = qs.get("u", [None])[0]
            if not target:
                self.send_error(400, "missing u")
                return
            self._serve_probe(target)
            return
        # ---- v5.3: PLAYLIST CONGELADO -------------------------------------------
        # Cada title tiene UN id (/v/<id>/x.m3u8) que no cambia jamás. La primera
        # vez se arma la lista COMPLETA de segmentos y desde entonces SIEMPRE se
        # sirve igual: media-sequence 0, target fijo, ENDLIST, sin EXT-X-KEY.
        # El Chromecast deja de re-anclar el buffer porque no hay nada que revisar:
        # el playlist nunca caduca ni cambia de forma. (VOD de verdad.)
        if parsed.path.startswith("/v/"):
            self._serve_frozen(parsed.path, qs, body)
            return
        if not (parsed.path.startswith(("/h", "/p", "/s"))):
            self.send_error(404, "use /h/x.m3u8?u=, /p/x.ts?u= or /s/x.ts?u=&k=&iv=")
            return

        target = qs.get("u", [None])[0]
        if not target:
            self.send_error(400, "missing u")
            return

        is_seg = parsed.path.startswith(("/p", "/s"))
        has_range = bool(self.headers.get("Range"))

        if is_seg and not has_range:
            # el read-ahead arranca en cuanto la TV pide el segmento actual
            _ahead(target, self._referer, self._ua)
            hit = _cached(target)
            esperando = False
            if hit is None:
                with _lock:
                    esperando = target in _inflight
            if esperando:
                # el prefetch VA EN CAMINO para este mismo segmento: servirlo en
                # vivo abriría una 2ª conexión y partiría el cupo del mirror
                # (doble descarga = nunca sacan ventaja). Esperar al aire.
                for _ in range(75):  # hasta 30 s
                    time.sleep(0.4)
                    hit = _cached(target)
                    if hit is not None:
                        break
                    with _lock:
                        if target not in _inflight:
                            break  # el prefetch murió: servir en vivo como antes
            if hit is not None:
                if parsed.path.startswith("/s"):
                    self._serve_decrypted(target, qs.get("k", [None])[0],
                                          qs.get("iv", [None])[0], data=hit)
                else:
                    self._send_bytes(hit, "video/mp2t")
                return
            if parsed.path.startswith("/p") and target.split("?")[0].lower().endswith(".ts"):
                # segmento completo en memoria (rápido para el receiver)
                try:
                    with self._fetch_retry(target) as r:
                        data = r.read()
                except Exception as exc:  # noqa: BLE001
                    self.send_error(502, f"upstream: {exc}")
                    return
                _put(target, data)
                self._send_bytes(data, "video/mp2t")
                return

        if parsed.path.startswith("/s"):
            self._serve_decrypted(target, qs.get("k", [None])[0], qs.get("iv", [None])[0])
            return

        # v5.9 (pedido del dueño): SIN descargar ficheros enteros a disco —
        # streaming normal. El read-ahead de segmentos en RAM (~2 min) queda.
        # if parsed.path.startswith("/p") and target.split("?")[0].lower().endswith(
        #         (".mp4", ".mkv", ".m4v", ".webm")):
        #     if self._serve_filerc(target):
        #         return

        try:
            upstream = self._fetch_retry(target)
        except Exception as exc:  # noqa: BLE001
            self.send_error(502, f"upstream: {exc}")
            return

        with upstream:
            ctype = (upstream.headers.get("Content-Type") or "").lower()
            is_playlist = parsed.path.startswith("/h") or "mpegurl" in ctype
            if is_playlist and body:
                blob = upstream.read()
                if (upstream.headers.get("Content-Encoding") or "").lower() == "gzip":
                    # algunos CDN comprimen el .m3u8 aunque no se lo pidas
                    try:
                        blob = gzip.decompress(blob)
                    except OSError:
                        pass
                raw = blob.decode("utf-8", "replace")
                if raw.lstrip().startswith("#EXTM3U"):
                    self._send_bytes(
                        self._rewrite(raw, upstream.geturl()).encode(),
                        "application/vnd.apple.mpegurl",
                    )
                    return
                self._send_bytes(raw.encode(), "application/vnd.apple.mpegurl")
                return
            self.send_response(upstream.status)
            self._cors()
            for name in PASS_HEADERS:
                value = upstream.headers.get(name)
                if value:
                    self.send_header(name, value)
            self.send_header("Connection", "close")
            self.close_connection = True
            self.end_headers()
            if not body:
                return
            try:
                while True:
                    chunk = upstream.read(65536)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
            except (BrokenPipeError, ConnectionResetError):
                pass
            except Exception:  # noqa: BLE001
                # upstream murió a mitad: cuerpo truncado => el receiver re-pide
                # el segmento (y ahí sí lo absorbe _fetch_retry)
                self.close_connection = True

    def _serve_filerc(self, target: str) -> bool:
        """Si el fichero ya cubre el Range pedido, se sirve LOCAL (el mirror puede
        estar muriendo abajo y la TV ni se entera). False => servir vivo como antes."""
        rng = self.headers.get("Range") or ""
        info = _file_touch(target, self._referer, self._ua)
        if not info or not info.get("size"):
            return False
        start, end = 0, info["size"] - 1
        if rng.startswith("bytes="):
            spec = rng[6:].split(",")[0].strip()
            if spec.startswith("-"):
                n = int(spec[1:] or 0)
                start, end = max(0, info["size"] - n), info["size"] - 1
            else:
                a, _, b = spec.partition("-")
                start = int(a or 0)
                end = int(b) if b.isdigit() else info["size"] - 1
                end = min(end, info["size"] - 1)
        with _lock:
            have = info["have"]
            path = info["path"]
            size = info["size"]
        if end + 1 > have:
            return False  # el descargador aún no alcanza: vivo (y sigue llenando)
        low = target.split("?")[0].lower()
        ctype = "video/mp4" if ".mp4" in low else (
            "video/mp2t" if low.endswith(".ts") else "application/octet-stream")
        length = end - start + 1
        self.send_response(206 if self.headers.get("Range") else 200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(length))
        if self.headers.get("Range"):
            self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
        self._cors()
        self.close_connection = True
        self.end_headers()
        try:
            with open(path, "rb") as f:
                f.seek(start)
                left = length
                while left > 0:
                    chunk = f.read(min(262_144, left))
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    left -= len(chunk)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        return True

    def _frozen_link(self, key: str, i: int, seg: str, key_url: str | None,
                     iv: str | None) -> str:
        quoted = urllib.parse.quote(seg, safe="")
        path = "s" if key_url else "p"
        q = f"{self._base()}/v/{key}/{path}/{i}.bin?u={quoted}"
        if key_url:
            q += f"&k={urllib.parse.quote(key_url, safe='')}"
            if iv:
                q += f"&iv={iv}"
        return q + self._extra()

    def _frozen_bytes(self, key: str, plan: list) -> bytes:
        # target = segmento más largo (todas las duraciones <= target, HLS lo permite)
        target = 10
        out = ["#EXTM3U", "#EXT-X-VERSION:3",
               f"#EXT-X-TARGETDURATION:{target}", "#EXT-X-MEDIA-SEQUENCE:0"]
        for i, (seg, ku, iv) in enumerate(plan):
            out.append(f"#EXTINF:{target}.0,")
            out.append(self._frozen_link(key, i, seg, ku, iv))
        out.append("#EXT-X-ENDLIST")
        return ("\n".join(out) + "\n").encode()

    def _build_frozen(self, key: str, target: str) -> dict | None:
        try:
            upstream = self._fetch_retry(target)
        except Exception as exc:  # noqa: BLE001
            self.send_error(502, f"upstream: {exc}")
            return None
        with upstream:
            raw = upstream.read().decode("utf-8", "replace")
        if not raw.lstrip().startswith("#EXTM3U"):
            self._send_bytes(raw.encode(), "application/vnd.apple.mpegurl")
            return None
        plan: list = []
        manifest = upstream.geturl()
        self._collect_plan(raw, manifest, plan)
        if not plan:
            return None
        blob = self._frozen_bytes(key, plan)
        ent = {"plan": plan, "m3u8": blob, "manifest": manifest,
               "checked": time.time()}
        with _lock:
            _FROZEN[key] = ent
            _plans[manifest] = plan
            _ctx[manifest] = {"r": self._referer, "ua": self._ua}
            _last[manifest] = time.time()
            for i2, (u, _k, _iv) in enumerate(plan):
                _index[u] = (manifest, i2)
            while len(_FROZEN) > 8:
                _FROZEN.popitem(last=False)
        return ent

    def _refresh_frozen(self, key: str, target: str) -> None:
        """Cambia SOLO las URLs origen del plan (índices y m3u8 intactos)."""
        try:
            upstream = self._fetch_retry(target)
        except Exception:  # noqa: BLE001
            return
        with upstream:
            raw = upstream.read().decode("utf-8", "replace")
        if not raw.lstrip().startswith("#EXTM3U"):
            return
        fresh: list = []
        self._collect_plan(raw, upstream.geturl(), fresh)
        if len(fresh) < 2:
            return
        new_manifest = upstream.geturl()
        with _lock:
            ent = _FROZEN.get(key)
            if not ent:
                return
            old = ent["plan"]
            if len(fresh) != len(old):
                return  # la fuente cambió de verdad (otro corte): no tocar
            prev_pk = ent["manifest"]
            ent["plan"] = list(fresh)
            ent["manifest"] = new_manifest
            _plans[new_manifest] = fresh
            _ctx[new_manifest] = {"r": self._referer, "ua": self._ua}
            _pos[new_manifest] = _pos.get(prev_pk, 0)
            _last[new_manifest] = _last.get(prev_pk, 0)
            for i2, (u, _k, _iv) in enumerate(fresh):
                _index[u] = (new_manifest, i2)
            _plans.pop(prev_pk, None)
            _ctx.pop(prev_pk, None)
            _pos.pop(prev_pk, None)
            _last.pop(prev_pk, None)
            _FROZEN.move_to_end(key)

    def _serve_frozen(self, path: str, qs: dict, body: bool):
        parts = path.split("/")          # ["", "v", key, "x.m3u8" | "p" | "s", "N.bin"]
        key = parts[2] if len(parts) > 2 else ""
        what = parts[3] if len(parts) > 3 else ""
        segid = parts[4] if len(parts) > 4 else what
        target = qs.get("u", [None])[0]   # opcional en segmentos (el plan lo tiene)
        if not key or (what.endswith(".m3u8") and not target):
            self.send_error(400, "uso /v/<k>/x.m3u8?u= | /v/<k>/p/N.bin")
            return
        if what == "seek":
            # el app nos dice DÓNDE está el playhead real (la TV pide segmentos
            # 3-4x más rápido de lo que reproduce: sin esto el filler se queda
            # atrás del punto de consumo y el buffer visible nunca crece)
            i2 = qs.get("i", [""])[0]
            n2 = qs.get("n", [""])[0]
            if i2.isdigit() and n2.isdigit():
                with _lock:
                    ent = _FROZEN.get(key)
                    if ent:
                        idx = min(int(i2), len(ent["plan"]) - 1)
                        pk = ent["manifest"]
                        if idx > _pos.get(pk, -1):
                            _pos[pk] = idx
                        _last[pk] = time.time()
            self._send_bytes(b"ok\n", "text/plain")
            return
        if what.endswith(".m3u8"):
            if not target:
                self.send_error(400, "falta u=")
                return
            with _lock:
                ent = _FROZEN.get(key)
            if ent is None:
                if not body:
                    self.send_error(404, "sin plan")
                    return
                fresh = self._build_frozen(key, target)
                if fresh is None:
                    self.send_error(502, "plan vacío")
                    return
                ent = fresh
            elif (time.time() - ent.get("checked", 0)) > 20:
                # v5.5: REFRESCO SILENCIOSO — cada media hora los tokens del
                # mirror caducan; si solo reemplazamos las URLs del plan (el
                # bytes del m3u8 NO cambia), la TV sigue con su playlist y
                # ningún segmento queda huérfano (antes: re-list de app con
                # manifest nuevo ⇒ todo el aire prefeteado se perdía ⇒ el
                # filler partía de cero ⇒ buffering recurrente)
                ent["checked"] = time.time()
                self._refresh_frozen(key, target)
            self._send_bytes(ent["m3u8"], "application/vnd.apple.mpegurl",
                             no_cache=True)
            return
            # re-list: si la fuente ya no responde, el playlist NO cambia — la TV
            # sigue con lo suyo (era el motivo #1 de los re-ancles)
            self._send_bytes(ent["m3u8"], "application/vnd.apple.mpegurl",
                             no_cache=True)
            return
        # segmento: /v/<k>/p/N.bin o /s/N.bin — el N FIJO lo indexa en el plan
        try:
            n = int(segid.split("_")[0].split(".")[0])
        except ValueError:
            self.send_error(400, "índice")
            return
        with _lock:
            ent = _FROZEN.get(key)
            if ent:
                # el plan puede haber REFRESCADO su manifiesto (v5.5): resolver
                # siempre contra la copia viva de ent, no contra _plans[antiguo]
                _pos[ent["manifest"]] = n
                _last[ent["manifest"]] = time.time()
        if not ent or n >= len(ent["plan"]):
            # proxy reiniciado a mitad de capítulo: la URL del segmento ya trae
            # el origen real (y k/iv si cifra) — servirlo directo, sin plan
            if what.startswith("s") and qs.get("k", [None])[0]:
                self._serve_decrypted(target, qs["k"][0], qs.get("iv", [None])[0])
                return
            if what.startswith("p"):
                self._serve_segment(target)
                return
            self.send_error(404, "segmento fuera de plan")
            return
        seg, ku, iv = ent["plan"][n]
        self._seg_url = seg          # para que _ahead/índice lo reconozcan
        if ku:
            self._serve_decrypted(seg, ku, iv,
                                  via_index=True, seg_hint=(key, n))
            return
        # mismo camino que /p/x.ts (cache + espera inflight + fetch)
        self._serve_segment(seg)

    def _serve_probe(self, target: str):
        import json as _json

        info = {"url": target, "ok": False}
        try:
            with self._fetch(target) as r:
                ctype = (r.headers.get("Content-Type") or "").lower()
                blob = r.read(2048)
                if (r.headers.get("Content-Encoding") or "").lower() == "gzip":
                    # sólo leemos 2 KB: un decompress normal truena con el corte
                    try:
                        blob = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(blob)
                    except zlib.error:
                        pass
                head = blob.decode("utf-8", "replace")
                info.update(
                    ok=True,
                    status=r.status,
                    type=ctype,
                    final=r.geturl(),
                    playlist=head.lstrip().startswith("#EXTM3U"),
                )
                if info["playlist"]:
                    info["live"] = "#EXT-X-ENDLIST" not in head
                    info["encrypted"] = "#EXT-X-KEY" in head and "METHOD=NONE" not in head
        except Exception as exc:  # noqa: BLE001
            info["error"] = str(exc)
        self._send_bytes(_json.dumps(info).encode(), "application/json")

    def _serve_decrypted(self, seg_url: str, key_url: str | None, iv_hex: str | None,
                         data: bytes | None = None, **_kw):
        if data is None:
            data = _cached(seg_url)
        if data is None:
            try:
                with self._fetch_retry(seg_url) as r:
                    data = r.read()
                _put(seg_url, data)
            except Exception as exc:  # noqa: BLE001
                self.send_error(502, f"segment: {exc}")
                return
        if key_url:
            key = KEYS.get(key_url)
            if key is None:
                try:
                    with self._fetch_retry(key_url) as r:
                        key = r.read()
                except Exception as exc:  # noqa: BLE001
                    self.send_error(502, f"key: {exc}")
                    return
                KEYS[key_url] = key
            iv = bytes.fromhex(iv_hex) if iv_hex else b"\x00" * 16
            try:
                dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
                data = dec.update(data) + dec.finalize()
            except Exception as exc:  # noqa: BLE001
                self.send_error(502, f"decrypt: {exc}")
                return
        self._send_bytes(data, "video/mp2t")


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--port", type=int, default=8766)
    p.add_argument("--bind", default="0.0.0.0")
    a = p.parse_args(argv)
    threading.Thread(target=_filler, name="filler", daemon=True).start()
    srv = ThreadingHTTPServer((a.bind, a.port), Handler)
    srv.daemon_threads = True
    print(f"castproxy on http://{a.bind}:{a.port}", flush=True)
    srv.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
