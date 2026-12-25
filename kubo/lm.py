#!/usr/bin/env python3
"""lm - resolvedor de lookmovie2 para Kubo.

Convierte "esta película/serie (imdb tt0816692)" en un HLS reproducible:

    búsqueda  /api/v1/movies/do-search/?q=        -> slug
    ficha     /movies/view/<slug>                 -> link a /movies/play/...
    reproductor /movies/play/<...>                -> id + hash + expires
    acceso    /api/v1/security/movie-access       -> m3u8 (+ subtítulos VTT)

Sin cuenta, sin captcha, sin token de sesión: lo único que caduca es el
`expires` del reproductor (~24 h), y como se pide en el momento, da igual.

Series usan /shows/... y /api/v1/security/episode-access.

    python3 lm.py tt0816692                 # película
    python3 lm.py tt0903747 1 1             # serie, temporada 1 episodio 1
"""

from __future__ import annotations

import gzip
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

BASE = "https://www.lookmovie2.to"          # solo Referer del video
API = "https://lmscript.xyz"                 # la videoteca nueva (misma casa)
CACHE_DIR = Path(os.environ.get("KUBO_CACHE", str(Path.home() / "agent-workspace/out/castctl")))
CACHE = CACHE_DIR / "lm_cache.json"
UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0 Safari/537.36"
)
SPANISH = ("spanish", "español", "espanol", "es", "latino", "latam", "español latino")
_LOCK = threading.Lock()


# --------------------------------------------------------------- http ----
def _get(url: str, ref: str | None = None, xhr: bool = False, timeout: int = 25) -> str:
    h = {
        "User-Agent": UA,
        "Accept-Encoding": "gzip",
        "Accept-Language": "es-MX,es;q=0.9,en;q=0.8",
    }
    if ref:
        h["Referer"] = ref
    if xhr:
        h["X-Requested-With"] = "XMLHttpRequest"
    req = urllib.request.Request(url, headers=h)
    with urllib.request.urlopen(req, timeout=timeout) as f:
        raw = f.read()
        if f.headers.get("Content-Encoding") == "gzip":
            raw = gzip.decompress(raw)
    return raw.decode("utf-8", "replace")


def _json(url: str) -> dict:
    """JSON de la API nueva. Un fallo de red NO se confunde con 'no existe':
    aquí todo error de transporte levanta RuntimeError."""
    body = _get(url, ref=BASE + "/")
    try:
        return json.loads(body)
    except Exception as e:
        raise RuntimeError("la videoteca no respondió — reintentemos en un rato") from e


def _api(path: str, **params) -> dict:
    q = "&".join(f"{k}={urllib.parse.quote(str(v))}" for k, v in params.items() if v != "")
    return _json(f"{API}{path}?{q}" if q else f"{API}{path}")


def cache_read() -> dict:
    try:
        return json.loads(CACHE.read_text())
    except Exception:
        return {}


def cache_write(data: dict) -> None:
    try:
        CACHE.parent.mkdir(parents=True, exist_ok=True)
        tmp = CACHE.with_suffix(".tmp")
        tmp.write_text(json.dumps(data))
        tmp.replace(CACHE)
    except Exception:
        pass


def _fold(t: str) -> str:
    t = (t or "").casefold()
    try:
        import unicodedata

        t = "".join(
            c if unicodedata.category(c) != "Mn" else "" for c in unicodedata.normalize("NFD", t)
        )
    except Exception:
        pass
    return re.sub(r"[^a-z0-9]+", " ", t).strip()


def imdb_of(slug: str) -> str:
    """El slug de la videoteca empieza por el número IMDb: 2861424-rick-y..."""
    m = re.match(r"^(\d+)-", slug or "")
    return ("tt" + m.group(1)) if m else ""


def search(q: str, kind: str = "movie") -> list[dict]:
    path = "/v2/movies/search" if kind == "movie" else "/v2/shows/search"
    d = _api(path, q=q)
    items = d.get("items") or d.get("results") or (d if isinstance(d, list) else [])
    out = []
    for r in items or []:
        slug = r.get("slug") or ""
        if not slug:
            continue
        out.append(
            {
                "slug": slug,
                "id": r.get("id"),
                "title": r.get("title") or "",
                "year": r.get("year"),
                "imdb": imdb_of(slug),
            }
        )
    return out


def query_variants(imdb: str, title: str) -> list[str]:
    """Consultas alternativas: JustWatch añade sufijos que la videoteca no usa."""
    out: list[str] = []
    t = (title or "").strip()
    if t:
        out.append(t)
        if ":" in t:
            out.append(t.split(":", 1)[0].strip())
        if "-" in t:
            out.append(t.replace("-", " "))
    if imdb.lower().startswith("tt") and imdb[2:].isdigit():
        out.append(imdb[2:])    # el slug empieza por el número IMDb
    return list(dict.fromkeys(x for x in out if len(x) >= 2))


def find(imdb: str, title: str = "", kind: str = "movie", fresh: bool = False) -> dict | None:
    """Slug en la videoteca para un imdb/título. Empareja por imdb (el prefijo
    del slug) y si no, por título exacto. Los NO existen se cachean 30 min,
    los fallos de red NUNCA se cachean (eso envenenó la caché vieja)."""
    imdb = (imdb or "").strip()
    key = f"{kind}:{imdb or _fold(title)}"
    if not fresh:
        with _LOCK:
            hit = cache_read().get(key)
        if hit:
            if hit.get("ts", 0) > time.time() - (7 * 86400 if hit.get("ok") else 1800):
                return None if not hit.get("ok") else hit

    last_err = None
    for q in query_variants(imdb, title) or ([title] if title else []):
        try:
            res = search(q, kind)
        except RuntimeError as e:
            last_err = e
            continue
        want = _fold(title)
        for r in res:
            if (imdb and r["imdb"] == imdb) or (want and _fold(r["title"]) == want):
                rec = {"ok": True, "slug": r["slug"], "imdb": r["imdb"] or imdb, "ts": time.time()}
                with _LOCK:
                    data = cache_read()
                    data[key] = rec
                    cache_write(data)
                return rec
        if res and want:   # nada exacto: el primer candidato razonable
            r = res[0]
            ft, fr = _fold(r["title"]), want
            if ft == fr or fr.startswith(ft) or ft.startswith(fr):
                rec = {"ok": True, "slug": r["slug"], "imdb": r["imdb"] or imdb, "ts": time.time()}
                with _LOCK:
                    data = cache_read()
                    data[key] = rec
                    cache_write(data)
                return rec
    if last_err:           # la videoteca no respondió: NO cachear
        raise last_err
    with _LOCK:
        data = cache_read()
        data[key] = {"ok": False, "ts": time.time()}
        cache_write(data)
    return None


# ------------------------------------------------------------- streams ----
def _pick(streams: dict) -> str:
    if not isinstance(streams, dict):
        return ""
    for q in ("1080p", "720p", "480p", "360p"):
        if streams.get(q):
            return streams[q]
    for v in streams.values():
        if isinstance(v, str) and v:
            return v
    return ""


def _subs(items) -> list[dict]:
    """Subtítulos de la API nueva: [{language, iso_code, url}] (también acepta
    el formato viejo {language, file})."""
    out = []
    for s in items or []:
        if not isinstance(s, dict):
            continue
        url = s.get("url") or s.get("file") or ""
        if isinstance(url, list):
            url = next((x for x in url if isinstance(x, str) and x), "")
        if not isinstance(url, str) or not url:
            continue
        if not url.startswith("http"):
            url = API + url
        lang = (s.get("language") or s.get("iso_code") or "")
        out.append({"lang": lang, "url": url, "es": lang.lower() in SPANISH})
    return out


def _view(kind_singular: str, slug: str | None = None, ep_id=None) -> dict:
    """Ficha con streams+subtítulos. movies/view?slug= | episodes/view?id=."""
    params = {"slug": slug} if slug else {"id": ep_id}
    return _api(f"/v2/{kind_singular}/view", expand="streams,subtitles", **params)


def _show_view(slug: str) -> dict:
    return _api("/v2/shows/view", slug=slug, expand="episodes")


def _show_episodes(slug: str) -> dict[int, dict]:
    """{número_de_temporada: [episodios]}"""
    d = _show_view(slug)
    by: dict[int, dict] = {}
    for e in d.get("episodes") or []:
        try:
            s = int(e.get("season") or 0)
        except (TypeError, ValueError):
            continue
        by.setdefault(s, []).append(e)
    return by


def _epn(e: dict) -> int:
    try:
        return int(str(e.get("episode") or 0))
    except (TypeError, ValueError):
        return 0


def _real_url(u: str) -> str:
    """Algunos hosts devuelven /seg-... relativos dentro del m3u8; aquí solo
    validamos que sea una URL de playlist."""
    return u if u.startswith("http") else ""


def stream(slug: str, kind: str = "movie", season: int = 1, episode: int = 1) -> dict:
    """Slug -> stream HLS firmado (+ subtítulos). Los enlaces caducan, así que
    se piden EN EL MOMENTO de reproducir, nunca cacheados."""
    if kind == "movie":
        d = _view("movies", slug=slug)
        st = d.get("streams") or {}
        url = _pick(st)
        if not url:
            raise RuntimeError("sin stream disponible")
        return {
            "url": url,
            "subs": _subs(d.get("subtitles")),
            "title": d.get("title") or "",
            "season": None,
            "episode": None,
            "ep_title": "",
            "real_episode": None,
            "missing": False,
            "referer": BASE + "/",
        }

    eps_by_season = _show_episodes(slug)
    eps = sorted(eps_by_season.get(int(season or 1)) or [], key=_epn)
    if not eps:
        raise RuntimeError(f"la temporada {season} no aparece ahora en la lista — reintenta en un rato")
    hit = next((e for e in eps if _epn(e) == int(episode or 1)), None)
    if not hit:
        raise RuntimeError(f"T{int(season or 1)}E{int(episode or 1)} no aparece ahora en la lista — reintenta en un rato")
    d = _view("episodes", ep_id=hit.get("id"))
    st = d.get("streams") or {}
    url = _pick(st)
    if not url:
        raise RuntimeError("sin stream disponible")
    return {
        "url": url,
        "subs": _subs(d.get("subtitles")),
        "title": d.get("title") or hit.get("title") or "",
        "season": int(season or 1),
        "episode": int(episode or 1),
        "ep_title": hit.get("title") or d.get("title") or "",
        "real_episode": _epn(hit),
        "missing": False,
        "referer": BASE + "/",
    }


def seasons(imdb: str, title: str = "", fresh: bool = False) -> list[dict]:
    """Temporadas y capítulos que de verdad hay: [{season, count, episodes:[1,2,…]}]."""
    key = f"eps:{imdb or _fold(title)}"
    if not fresh:
        with _LOCK:
            hit = cache_read().get(key)
        if hit and hit.get("ts", 0) > time.time() - 86400 and hit.get("seasons"):
            return hit["seasons"]

    try:
        found = find(imdb, title, "show", fresh=fresh)
    except RuntimeError:
        if fresh:
            raise
        return seasons(imdb, title, fresh=True)  # un reintento con red viva
    if not found:
        raise RuntimeError("serie no está en la videoteca")
    by: dict[int, set] = {}
    for s, eps in _show_episodes(found["slug"]).items():
        for e in eps:
            n = _epn(e)
            if n:
                by.setdefault(s, set()).add(n)
    out = [{"season": s, "count": len(v), "episodes": sorted(v)} for s, v in sorted(by.items()) if s]
    if not out:
        raise RuntimeError("la serie aún no lista capítulos en la videoteca")
    with _LOCK:
        data = cache_read()
        data[key] = {"ts": time.time(), "seasons": out}
        cache_write(data)
    return out


def play(imdb: str, title: str = "", kind: str = "movie", season: int = 1, episode: int = 1) -> dict:
    """imdb/título -> stream listo para el proxy. Levanta RuntimeError si no está."""
    hit = find(imdb, title, kind)
    if not hit:
        raise RuntimeError("no está en la videoteca")
    return stream(hit["slug"], kind, season, episode)


def check(imdb: str, title: str = "", kind: str = "movie") -> bool:
    return bool(find(imdb, title, kind))


if __name__ == "__main__":
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        raise SystemExit(0)
    imdb = args[0]
    kind = "show" if len(args) > 2 else "movie"
    s, e = (int(args[1]), int(args[2])) if kind == "show" else (1, 1)
    r = play(imdb, "", kind, s, e)
    print("URL :", r["url"])
    print("TIT :", r["title"], "| cap:", r["ep_title"], "| real:", r["real_episode"])
    print("SUBS:", len(r["subs"]), "| es:", sum(1 for x in r["subs"] if x["es"]))
