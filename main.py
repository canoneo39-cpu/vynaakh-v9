"""VynaaGrab — authorized download website and API, powered by FastAPI.

Run with: uvicorn main:app --host 0.0.0.0 --port 8000
Configure the allowlist before enabling YouTube extraction. Only use media
for which both the necessary platform authorization and distribution rights exist.
"""
from __future__ import annotations

import json
from functools import lru_cache
from urllib.request import urlopen
import logging
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Literal
from urllib.parse import parse_qs, urlencode, urlsplit

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, RedirectResponse
from pydantic import BaseModel, Field

log = logging.getLogger("uvicorn.error")
VIDEO_ID = re.compile(r"^[A-Za-z0-9_-]{11}$")
YT_HOSTS = {"youtube.com", "www.youtube.com", "m.youtube.com",
            "music.youtube.com", "youtu.be", "www.youtu.be"}
MediaFormat = Literal["mp4", "mp3"]


def env_int(name: str, default: int, low: int, high: int) -> int:
    value = int(os.getenv(name, str(default)))
    if not low <= value <= high:
        raise RuntimeError(f"{name} must be within {low}–{high}")
    return value


# Fail closed: no unrestricted public downloader.
ALLOWLIST = frozenset(v.strip() for v in
                      os.getenv("AUTHORIZED_VIDEO_IDS", "").split(",") if v.strip())
if any(not VIDEO_ID.fullmatch(v) for v in ALLOWLIST):
    raise RuntimeError("AUTHORIZED_VIDEO_IDS must contain comma-separated 11-character video IDs.")

ENABLE_YTDLP = os.getenv("ENABLE_YTDLP", "false").lower() == "true"
YOUTUBE_API_KEY = os.getenv("YOUTUBE_API_KEY", "").strip()
ALLOW_ALL_CORS = os.getenv("CORS_ALLOW_ALL", "false").lower() == "true"
MAX_MB = env_int("MAX_DOWNLOAD_MB", 75, 1, 200)
MAX_SECONDS = env_int("MAX_VIDEO_SECONDS", 900, 1, 3600)
TIMEOUT = env_int("DOWNLOAD_TIMEOUT_SECONDS", 90, 10, 180)
MAX_BYTES = MAX_MB * 1024 * 1024
# One running download per process; keep a single Uvicorn worker.
download_slot = threading.BoundedSemaphore(1)

# Optional stable links on your own authorized media host. No link supplied by
# a visitor is fetched or redirected to. This is often more reliable than
# extraction from a shared hosting IP.
try:
    HOSTED_MEDIA = json.loads(os.getenv("HOSTED_MEDIA_JSON", "{}"))
    if not isinstance(HOSTED_MEDIA, dict):
        raise ValueError("Expected an object")
    for item_id, links in HOSTED_MEDIA.items():
        if not VIDEO_ID.fullmatch(item_id) or not isinstance(links, dict):
            raise ValueError("Invalid video ID or format mapping")
        for media_format, link in links.items():
            if not isinstance(link, str) or media_format not in {"mp4", "mp3"}:
                raise ValueError("Expected mp4/mp3 HTTPS links")
            parsed = urlsplit(link)
            if (parsed.scheme != "https" or not parsed.hostname or
                    parsed.username or parsed.password or any(c.isspace() for c in link)):
                raise ValueError("Hosted links must be public, valid HTTPS URLs")
except (TypeError, ValueError) as exc:
    raise RuntimeError("Invalid HOSTED_MEDIA_JSON configuration") from exc

# Render adds RENDER_EXTERNAL_URL automatically. Set PUBLIC_BASE_URL if using
# Railway or a custom domain. Never derive download links from an untrusted Host.
PUBLIC_BASE_URL = (os.getenv("PUBLIC_BASE_URL") or os.getenv("RENDER_EXTERNAL_URL")
                   or f"http://127.0.0.1:{os.getenv('PORT', '8000')}").rstrip("/")
base = urlsplit(PUBLIC_BASE_URL)
local_http = base.scheme == "http" and base.hostname in {"localhost", "127.0.0.1"}
if (not (base.scheme == "https" or local_http) or not base.hostname
        or base.username or base.password or base.query or base.fragment or
        base.path not in ("", "/")):
    raise RuntimeError("PUBLIC_BASE_URL must be an HTTPS service origin (HTTP localhost allowed).")

BASE_DIR = Path(__file__).resolve().parent
WEB_DIR = BASE_DIR
MEDIA_DIR = BASE_DIR
app = FastAPI(title="VynaaGrab · Authorized Download API", version="2.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=[v.strip().rstrip("/") for v in os.getenv("VYNAA_FRONTEND_ORIGINS", "https://vynaakh-v9.netlify.app").split(",") if v.strip()],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "Authorization"],
    expose_headers=["Content-Disposition", "Content-Length"],
)


class DownloadRequest(BaseModel):
    """Matches the existing VynaaKH front-end POST JSON exactly."""
    videoId: str | None = Field(default=None, max_length=100)
    sourceUrl: str | None = Field(default=None, max_length=2048)
    title: str | None = Field(default=None, max_length=500)
    format: MediaFormat = "mp4"


def parse_video_id(value: str) -> str:
    """Only accept YouTube video IDs or recognized YouTube watch/short links."""
    value = value.strip()
    if VIDEO_ID.fullmatch(value):
        return value
    try:
        u = urlsplit(value)
        if (u.scheme not in {"https", "http"} or u.hostname not in YT_HOSTS
                or u.username or u.password or u.port is not None):
            raise ValueError("Invalid YouTube URL")
        parts = [part for part in u.path.split("/") if part]
        if u.hostname in {"youtu.be", "www.youtu.be"} and len(parts) == 1:
            identifier = parts[0]
        elif u.path == "/watch":
            values = parse_qs(u.query).get("v", [])
            identifier = values[0] if len(values) == 1 else ""
        elif len(parts) == 2 and parts[0] in {"shorts", "embed", "live"}:
            identifier = parts[1]
        else:
            identifier = ""
        if VIDEO_ID.fullmatch(identifier):
            return identifier
    except (ValueError, IndexError):
        pass
    raise HTTPException(400, "Invalid YouTube video ID or URL.")


def resolve_id(first: str | None, second: str | None) -> str:
    if not first and not second:
        raise HTTPException(400, "Provide a YouTube URL or video ID.")
    a = parse_video_id(first) if first else None
    b = parse_video_id(second) if second else None
    if a and b and a != b:
        raise HTTPException(400, "URL and video ID do not match.")
    return a or b  # type: ignore[return-value]


def authorized(video_id: str, media_format: MediaFormat) -> str | None:
    # Only admin-configured IDs or hosted mappings can be served.
    hosted = HOSTED_MEDIA.get(video_id, {}).get(media_format)
    if hosted:
        return hosted
    if video_id not in ALLOWLIST:
        raise HTTPException(403, "This video is not in the authorized download list.")
    if not ENABLE_YTDLP:
        raise HTTPException(403, "YouTube extraction is disabled. Configure an authorized hosted file or enable permitted extraction.")
    return None


def local_media_path(identifier: str, media_format: MediaFormat) -> Path | None:
    """Only files deliberately placed in the private owner's media catalog."""
    if not VIDEO_ID.fullmatch(identifier):
        return None
    path = MEDIA_DIR / f"{identifier}.{media_format}"
    return path if path.is_file() and not path.is_symlink() else None


@app.get("/", include_in_schema=False)
def root():
    return FileResponse(WEB_DIR / "index.html", headers={"Cache-Control": "no-cache"})


@app.get("/assets/icon.svg", include_in_schema=False)
def app_icon():
    return FileResponse(WEB_DIR / "icon.svg", media_type="image/svg+xml")


@app.get("/health")
def health():
    return {"status": "ok", "extraction_enabled": ENABLE_YTDLP,
            "authorized_video_count": len(ALLOWLIST),
            "hosted_video_count": len(HOSTED_MEDIA),
            "local_file_count": sum(1 for p in MEDIA_DIR.glob("*") if
                                    p.is_file() and VIDEO_ID.fullmatch(p.stem)),
            "demo_available": (MEDIA_DIR / "demo.mp4").is_file()}


@lru_cache(maxsize=128)
def youtube_metadata(identifier: str, hour: int) -> dict:
    """Optional official public metadata (only configured authorized videos)."""
    if not YOUTUBE_API_KEY:
        return {}
    query = urlencode({"part": "snippet,contentDetails", "id": identifier, "key": YOUTUBE_API_KEY})
    try:
        with urlopen("https://www.googleapis.com/youtube/v3/videos?" + query, timeout=6) as response:
            data = json.loads(response.read(1024 * 1024))
        item = data["items"][0]
        snippet = item.get("snippet", {})
        return {"title": snippet.get("title", ""), "channel": snippet.get("channelTitle", ""),
                "duration": item.get("contentDetails", {}).get("duration", "")}
    except Exception:
        # Never display keys, upstream request URLs or raw errors.
        return {}


@app.get("/inspect")
def inspect_video(url: str = Query(..., max_length=2048)):
    """Validate an input and report authorization without extracting media."""
    identifier = parse_video_id(url)
    modes = {}
    for fmt in ("mp4", "mp3"):
        if local_media_path(identifier, fmt):
            modes[fmt] = "local"
        elif HOSTED_MEDIA.get(identifier, {}).get(fmt):
            modes[fmt] = "hosted"
        elif identifier in ALLOWLIST and ENABLE_YTDLP:
            modes[fmt] = "authorized_extraction"
    metadata = youtube_metadata(identifier, int(time.time() // 3600)) if modes else {}
    return {"videoId": identifier, "availableFormats": list(modes), **metadata,
            "sources": modes,
            "thumbnail": "https://i.ytimg.com/vi/" + identifier + "/hqdefault.jpg",
            "watchUrl": "https://www.youtube.com/watch?v=" + identifier,
            "message": ("Source configured; the actual file still needs to be checked."
                        if modes else "No authorized downloadable source is configured for this video.")}


@app.get("/demo/{media_format}")
def demo(media_format: MediaFormat):
    """Original app-generated sample. Not a YouTube video."""
    path = MEDIA_DIR / f"demo.{media_format}"
    if not path.is_file():
        raise HTTPException(404, "Demo file unavailable.")
    return FileResponse(path, filename=f"VynaaGrab-demo.{media_format}",
                        media_type="video/mp4" if media_format == "mp4" else "audio/mpeg",
                        headers={"Cache-Control": "no-store"}, content_disposition_type="attachment")


@app.post("/download")
def prepare_download(body: DownloadRequest):
    """Existing web app expects JSON shaped like {"url": "https://..."}.
    Do not extract here: the open-file button makes the actual GET request.
    """
    identifier = resolve_id(body.videoId, body.sourceUrl)
    hosted = None if local_media_path(identifier, body.format) else authorized(identifier, body.format)
    url = hosted or PUBLIC_BASE_URL + "/download?" + urlencode(
        {"id": identifier, "format": body.format})
    return {"url": url, "videoId": identifier, "format": body.format}


def stop_process(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    try:
        if os.name == "posix":
            os.killpg(proc.pid, signal.SIGKILL)  # includes ffmpeg child
        else:
            proc.kill()
    except ProcessLookupError:
        pass
    proc.wait()


def build_media(directory: Path, identifier: str, media_format: MediaFormat) -> Path:
    """Execute yt-dlp without shell, arbitrary input URLs or user-supplied options."""
    canonical_url = "https://www.youtube.com/watch?v=" + identifier
    command = [
        sys.executable, "-m", "yt_dlp",
        "--ignore-config", "--no-playlist", "--no-cache-dir",
        "--no-progress", "--no-warnings",
        "--socket-timeout", "15", "--retries", "1", "--fragment-retries", "1",
        "--max-filesize", f"{MAX_MB}M",
        "--match-filter", f"duration <= {MAX_SECONDS} & !is_live",
        "--js-runtimes", "node",
        "--output", str(directory / "media.%(ext)s"),
    ]
    if media_format == "mp3":
        command += ["--format", "bestaudio/best", "--extract-audio",
                    "--audio-format", "mp3", "--audio-quality", "128K"]
    else:
        # Prefer H.264/AAC in MP4, up to 720p, for broad mobile compatibility.
        command += ["--format",
                    "bv[height<=720][ext=mp4][vcodec^=avc1]+ba[ext=m4a]/"
                    "b[height<=720][ext=mp4][vcodec^=avc1]",
                    "--merge-output-format", "mp4"]
    command += ["--", canonical_url]

    # No cookies, proxy parameters, private-video credentials, or access-control bypass.
    # Capture diagnostic output on disk with a bound; never disclose raw logs to visitors.
    logfile = directory / "process.log"
    with logfile.open("wb") as output:
        try:
            proc = subprocess.Popen(
                command, stdout=output, stderr=output, stdin=subprocess.DEVNULL,
                cwd=directory, start_new_session=(os.name == "posix"),
            )
        except OSError as exc:
            raise HTTPException(503, "Download worker could not start.") from exc
        started = time.monotonic()
        try:
            while proc.poll() is None:
                if time.monotonic() - started > TIMEOUT:
                    raise HTTPException(504, "Download exceeded the server time limit.")
                # Permit temporary audio/video/mux files but bound overall disk usage.
                size = 0
                for file in directory.glob("*"):
                    try:
                        if file.is_file():
                            size += file.stat().st_size
                    except FileNotFoundError:
                        continue
                if size > MAX_BYTES * 3 or logfile.stat().st_size > 256 * 1024:
                    raise HTTPException(413, "Download exceeded the server resource limit.")
                time.sleep(0.25)
            if proc.returncode != 0:
                log.warning("Permitted extraction failed (exit=%s).", proc.returncode)
                raise HTTPException(502, "Video unavailable, unsupported, or rejected by YouTube. Try an authorized hosted file.")
        finally:
            stop_process(proc)

    result = directory / ("media." + media_format)
    if not result.is_file() or result.stat().st_size == 0:
        raise HTTPException(422, "No compatible downloadable media found, or the duration/size limit was exceeded.")
    if result.stat().st_size > MAX_BYTES:
        raise HTTPException(413, "The file exceeds the download size limit.")
    return result


class TemporaryFileResponse(FileResponse):
    """Remove temporary media and release the worker even if a client disconnects."""

    def __init__(self, path: Path, directory: Path, **kwargs):
        super().__init__(path, **kwargs)
        self.directory = directory

    async def __call__(self, scope, receive, send):
        try:
            await super().__call__(scope, receive, send)
        finally:
            shutil.rmtree(self.directory, ignore_errors=True)
            download_slot.release()


@app.get("/download")
def download(
    url: str | None = Query(None, max_length=2048),
    id: str | None = Query(None, max_length=100),
    format: MediaFormat = "mp4",
):
    """GET /download?id=VIDEO_ID&format=mp4 (or ?url=...)."""
    identifier = resolve_id(id, url)
    local = local_media_path(identifier, format)
    if local:
        if local.stat().st_size > MAX_BYTES:
            raise HTTPException(413, "The file exceeds the server download limit.")
        return FileResponse(local, filename=f"VynaaGrab-{identifier}.{format}",
                            media_type="video/mp4" if format == "mp4" else "audio/mpeg",
                            content_disposition_type="attachment",
                            headers={"Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff"})
    hosted = authorized(identifier, format)
    if hosted:
        # Stable owner-hosted links avoid expensive extraction. Configure their
        # server Content-Disposition as attachment for direct browser download.
        return RedirectResponse(hosted, status_code=302)
    if not download_slot.acquire(blocking=False):
        raise HTTPException(429, "A download is already running. Try again shortly.",
                            headers={"Retry-After": "15"})
    directory: Path | None = None
    try:
        directory = Path(tempfile.mkdtemp(prefix="vynaa-"))
        path = build_media(directory, identifier, format)
        mime = "video/mp4" if format == "mp4" else "audio/mpeg"
        return TemporaryFileResponse(
            path, directory, media_type=mime, filename=f"VynaaGrab-{identifier}.{format}",
            content_disposition_type="attachment",
            headers={"Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff"},
        )
    except HTTPException:
        if directory:
            shutil.rmtree(directory, ignore_errors=True)
        download_slot.release()
        raise
    except Exception:
        if directory:
            shutil.rmtree(directory, ignore_errors=True)
        download_slot.release()
        log.exception("Unexpected download worker error")
        raise HTTPException(500, "Download could not be completed.")



# V10: serve a separate, credential-free Telegram browser client.
# Login and MTProto connections occur on the user's device, not on this API.
@app.get("/telegram-chat", include_in_schema=False)
async def telegram_chat():
    return FileResponse(
        BASE_DIR / "telegram-chat.html", media_type="text/html",
        headers={
            "Cache-Control": "no-store, private",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Content-Security-Policy": "frame-ancestors https://vynaakh-v9.netlify.app",
            "Permissions-Policy": "microphone=(self), camera=(), geolocation=()",
        },
    )

# Invitation-based VynaaKH membership; existing download API is unchanged.
from membership import router as membership_router
app.include_router(membership_router)

@app.middleware("http")
async def member_response_headers(request, call_next):
    response = await call_next(request)
    if request.url.path.startswith("/license"):
        response.headers["Cache-Control"] = "no-store, private"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Frame-Options"] = "DENY"
    return response
