"""The TalkToFit exercise library: catalog, labels and where its 3D files come from.

The catalog (names, muscles, form mistakes, equipment) is small and lives in this repository,
built by scripts/build_exercise_catalog.py. The 3D files (about 300 MB: one motion clip per
exercise and body, plus shared rigs, skins and equipment) live in a storage bucket. The browser
asks the app for /exercise-data/<path>; the app answers with a redirect to a short-lived signed
URL of that object, so the files never pass through the app's own workers.

Storage is picked from the environment:
- EXERCISE_S3_* (or the names Railway gives a bucket: BUCKET, ENDPOINT, REGION and a key pair),
- else EXERCISE_DATA_DIR, a local copy of TalkToFit's data folder (development),
- else none: the library works and the 3D viewer says the models aren't set up.
"""

import hashlib
import json
import os
import re
import threading
import time
from urllib.parse import quote, urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
CATALOG_PATH = os.path.join(HERE, "exercise_library", "catalog.json")
LICENSES_DIR = os.path.join(HERE, "exercise_library", "licenses")

# Display order for filters: top of the body to the bottom.
MUSCLES = (
    "Chest", "Front Delts", "Side Delts", "Rear Delts", "Upper Back", "Lats", "Traps", "Lower Back",
    "Biceps", "Triceps", "Forearms", "Core", "Obliques", "Glutes", "Quads", "Hamstrings",
    "Adductors", "Abductors", "Hip Flexors", "Calves", "Tibialis", "Neck",
)

EQUIPMENT = {
    "barbell": "Barbell",
    "dumbbell": "Dumbbell",
    "kettlebell": "Kettlebell",
    "cable": "Cable",
    "machine": "Machine",
    "smith": "Smith machine",
    "plate": "Plate",
    "band": "Resistance band",
    "suspension": "Suspension straps",
    "cardio": "Cardio machine",
    "bodyweight": "Bodyweight",
    "other": "Other",
}

CATEGORIES = {
    "squat": "Squats",
    "lunge": "Lunges",
    "legs": "Leg machines",
    "hinge": "Deadlifts and hinges",
    "glutes": "Glutes and lower back",
    "bench": "Bench press",
    "push": "Push-ups",
    "press": "Chest press and flyes",
    "raise": "Raises",
    "arms": "Arms",
    "rows": "Rows",
    "pulls": "Pull-ups and pulldowns",
    "core": "Core",
    "power": "Olympic lifts",
    "suspension": "Suspension",
    "mobility": "Mobility and stretching",
    "cardio": "Cardio",
}

# A muscle with at least this share of the work counts as a primary muscle.
PRIMARY_SHARE = 0.7

# Only these paths exist in TalkToFit's data folder; anything else is refused before it
# reaches the bucket.
ASSET_PATH = re.compile(
    r"(?:clips/[a-z0-9-]+-(?:male|female)\.bin"
    r"|rigs/[a-z0-9-]+\.(?:json|bin)"
    r"|equipment/[A-Za-z0-9-]+\.(?:json|bin)"
    r"|skins/(?:male|female)\.jpg)"
)

CONTENT_TYPES = {".bin": "application/octet-stream", ".json": "application/json", ".jpg": "image/jpeg"}

_catalog_lock = threading.Lock()
_catalog = None


def _load():
    global _catalog
    with _catalog_lock:
        if _catalog is None:
            with open(CATALOG_PATH, encoding="utf-8") as fh:
                data = json.load(fh)
            exercises = data["exercises"]
            for e in exercises:
                e["primary"] = [m["name"] for m in e["muscles"] if m["share"] >= PRIMARY_SHARE] or [e["muscles"][0]["name"]]
            exercises.sort(key=lambda e: e["name"].lower())
            _catalog = {"source": data.get("source") or {}, "list": exercises, "by_id": {e["id"]: e for e in exercises}}
    return _catalog


def all_exercises():
    return _load()["list"]


def get_exercise(exercise_id):
    return _load()["by_id"].get(exercise_id or "")


# Gym staples: search puts these first among equally good matches, so "squat" starts with the
# barbell squat rather than a banded or plyometric variant.
STAPLES = (
    "Barbell Squat", "Front Squat", "Dumbbell Goblet Squat", "Smith Machine Squat", "Machine Hack Squat",
    "Bulgarian Split Squat", "Machine Leg Press", "Machine Leg Extension", "Lying Leg Curl", "Seated Leg Curl",
    "Barbell Deadlift", "Barbell Romanian Deadlift", "Sumo Deadlift", "Trap Bar Deadlift", "Barbell Hip Thrust",
    "Barbell Walking Lunge", "Walking Lunge", "Barbell Bench Press", "Barbell Incline Bench Press",
    "Dumbbell Bench Press", "Dumbbell Incline Bench Press", "Machine Chest Press", "Dumbbell Chest Fly",
    "Cable Pec Fly", "Machine Pec Fly", "Parallel Bar Dips", "Push Up", "Barbell Overhead Press",
    "Standing Dumbbell Overhead Press", "Dumbbell Seated Overhead Press", "Arnold Press", "Dumbbell Lateral Raise",
    "Cable Rope Face Pulls", "Pull Ups", "Chin Ups", "Machine Assisted Pull Up", "Lat Pulldown",
    "Barbell Bent Over Row", "Dumbbell Single Arm Row", "Cable Seated Single Arm Row", "Barbell Shrug",
    "Dumbbell Shrug", "Barbell Curl", "Dumbbell Curl", "Dumbbell Hammer Curl", "EZ Bar Preacher Curl",
    "Cable Rope Pushdown", "Cable Bar Pushdown", "Cable Rope Overhead Tricep Extension", "Barbell Skullcrusher",
    "Standing Calf Raise (Machine)", "Seated Calf Raise", "Crunches", "Hanging Leg Raise", "Front Plank on Elbows",
)


def staple_ids():
    by_name = {e["name"].lower(): e["id"] for e in all_exercises()}
    return [by_name[n.lower()] for n in STAPLES if n.lower() in by_name]


def catalog_source():
    return _load()["source"]


def asset_path_ok(path):
    return bool(path) and ASSET_PATH.fullmatch(path) is not None


def license_texts():
    """(title, text) of every licence the 3D viewer ships with."""
    out = []
    for title, name in (
        ("TalkToFit 3D Exercises: exercises, body models and player", "talktofit.txt"),
        ("gym3d: gym machines and benches", "gym3d.txt"),
        ("three.js: 3D rendering", "three.txt"),
    ):
        try:
            with open(os.path.join(LICENSES_DIR, name), encoding="utf-8") as fh:
                out.append((title, fh.read().strip()))
        except OSError:
            continue
    return out


def _env(environ, *names):
    for name in names:
        value = (environ.get(name) or "").strip()
        if value:
            return value
    return ""


def _key_pair(environ):
    key, secret, _ = _key_pair_named(environ)
    return key, secret


def _key_pair_named(environ):
    # Railway gives a bucket a full-access pair and a read-only pair. The app only reads,
    # so the read-only pair wins when both are there. A pair is never mixed with another.
    for key_name, secret_name in (
        ("EXERCISE_S3_ACCESS_KEY_ID", "EXERCISE_S3_SECRET_ACCESS_KEY"),
        ("READ_ONLY_ACCESS_KEY_ID", "READ_ONLY_SECRET_ACCESS_KEY"),
        ("ACCESS_KEY_ID", "SECRET_ACCESS_KEY"),
    ):
        key, secret = _env(environ, key_name), _env(environ, secret_name)
        if key and secret:
            return key, secret, key_name
    return "", "", ""


def s3_settings(environ=None):
    """Bucket settings from the environment, or None when no bucket is configured."""
    environ = os.environ if environ is None else environ
    bucket = _env(environ, "EXERCISE_S3_BUCKET", "BUCKET")
    endpoint = _env(environ, "EXERCISE_S3_ENDPOINT", "ENDPOINT")
    key, secret, key_name = _key_pair_named(environ)
    if not (bucket and endpoint and key and secret):
        return None
    if "://" not in endpoint:
        endpoint = "https://" + endpoint
    style = _env(environ, "EXERCISE_S3_URL_STYLE").lower()
    return {
        "bucket": bucket,
        "endpoint": endpoint.rstrip("/"),
        "region": _env(environ, "EXERCISE_S3_REGION", "REGION") or "auto",
        "key": key,
        "secret": secret,
        "key_name": key_name,
        "prefix": (_env(environ, "EXERCISE_S3_PREFIX") or "talktofit/v1").strip("/"),
        "style": style if style in ("path", "virtual") else "virtual",
    }


def missing_s3_settings(environ=None):
    """The bucket variables the app can't find, by name (never their values)."""
    environ = os.environ if environ is None else environ
    missing = []
    if not _env(environ, "EXERCISE_S3_BUCKET", "BUCKET"):
        missing.append("EXERCISE_S3_BUCKET")
    if not _env(environ, "EXERCISE_S3_ENDPOINT", "ENDPOINT"):
        missing.append("EXERCISE_S3_ENDPOINT")
    if _key_pair(environ) == ("", ""):
        has_key = _env(environ, "EXERCISE_S3_ACCESS_KEY_ID", "READ_ONLY_ACCESS_KEY_ID", "ACCESS_KEY_ID")
        has_secret = _env(environ, "EXERCISE_S3_SECRET_ACCESS_KEY", "READ_ONLY_SECRET_ACCESS_KEY", "SECRET_ACCESS_KEY")
        if not has_key:
            missing.append("EXERCISE_S3_ACCESS_KEY_ID")
        if not has_secret:
            missing.append("EXERCISE_S3_SECRET_ACCESS_KEY")
        if has_key and has_secret:
            # Both halves are there, but from different pairs.
            missing.append("EXERCISE_S3_ACCESS_KEY_ID + EXERCISE_S3_SECRET_ACCESS_KEY (same pair)")
    return missing


class ExerciseStorage:
    """Where /exercise-data/<path> is answered from."""

    # Signed URLs live a day; one is reused for half of that, and the browser may keep the
    # redirect for a quarter, so a cached redirect always points at a URL still valid.
    SIGN_SECONDS = 24 * 3600
    REUSE_SECONDS = 12 * 3600
    REDIRECT_MAX_AGE = 6 * 3600

    def __init__(self, s3=None, local_dir=None):
        self.s3 = s3
        self.local_dir = local_dir if (local_dir and os.path.isdir(local_dir)) else None
        self._client = None
        self._signed = {}
        self._lock = threading.Lock()

    @classmethod
    def from_env(cls, environ=None):
        environ = os.environ if environ is None else environ
        s3 = s3_settings(environ)
        if s3:
            return cls(s3=s3)
        return cls(local_dir=_env(environ, "EXERCISE_DATA_DIR") or None)

    @property
    def mode(self):
        if self.s3:
            return "s3"
        if self.local_dir:
            return "local"
        return None

    @property
    def tag(self):
        """Changes whenever the bucket settings change. It goes into the 3D files' addresses, so
        a phone never follows a redirect it remembered from settings that were wrong."""
        if not self.s3:
            return "local"
        raw = "|".join(self.s3[k] for k in ("bucket", "endpoint", "key", "prefix", "style"))
        return hashlib.sha256(raw.encode()).hexdigest()[:10]

    def object_key(self, path):
        return f"{self.s3['prefix']}/{path}" if self.s3["prefix"] else path

    def _s3_client(self):
        if self._client is None:
            import boto3
            from botocore.config import Config

            self._client = boto3.client(
                "s3",
                endpoint_url=self.s3["endpoint"],
                region_name=self.s3["region"],
                aws_access_key_id=self.s3["key"],
                aws_secret_access_key=self.s3["secret"],
                config=Config(signature_version="s3v4", s3={"addressing_style": self.s3["style"]}),
            )
        return self._client

    def signed_url(self, path, now=None):
        now = time.time() if now is None else now
        with self._lock:
            cached = self._signed.get(path)
            if cached and cached[1] > now:
                return cached[0]
        url = self._s3_client().generate_presigned_url(
            "get_object",
            Params={"Bucket": self.s3["bucket"], "Key": self.object_key(path)},
            ExpiresIn=self.SIGN_SECONDS,
        )
        with self._lock:
            if len(self._signed) > 5000:
                self._signed.clear()
            self._signed[path] = (url, now + self.REUSE_SECONDS)
        return url

    def check(self, path="skins/male.jpg"):
        """Fetch one small file the way a phone would, and say what went wrong, if anything.

        Never returns a key or secret: only the bucket, the endpoint, which variable the key
        came from and the bucket's own error code."""
        import urllib.error
        import urllib.request
        import xml.etree.ElementTree as ET

        if not self.s3:
            return {"ok": False, "problem": "not_set_up", "missing": missing_s3_settings()}
        info = {"bucket": self.s3["bucket"], "endpoint": self.s3["endpoint"], "style": self.s3["style"],
                "prefix": self.s3["prefix"], "key_from": self.s3.get("key_name", ""),
                "key_start": self.s3["key"][:4], "region": self.s3["region"]}
        try:
            url = self.signed_url(path)
        except Exception as exc:  # a malformed endpoint, for one
            return dict(info, ok=False, problem="sign", detail=type(exc).__name__)
        info["host"] = urlsplit(url).netloc
        req = urllib.request.Request(url, headers={"Range": "bytes=0-0"})
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return dict(info, ok=True, status=resp.status)
        except urllib.error.HTTPError as exc:
            code = ""
            try:
                code = ET.fromstring(exc.read() or b"<x/>").findtext("Code") or ""
            except ET.ParseError:
                pass
            return dict(info, ok=False, problem="bucket", status=exc.code, code=code)
        except Exception as exc:  # DNS, TLS, timeout
            return dict(info, ok=False, problem="network", detail=type(exc).__name__ + ": " + str(exc)[:120])

    def local_file(self, path):
        if not self.local_dir:
            return None
        full = os.path.join(self.local_dir, *path.split("/"))
        return full if os.path.isfile(full) else None

    def csp_origins(self):
        """Origins the browser fetches 3D files from, for the Content-Security-Policy."""
        if not self.s3:
            return []
        parts = urlsplit(self.s3["endpoint"])
        endpoint_origin = f"{parts.scheme}://{parts.netloc}"
        virtual_origin = f"{parts.scheme}://{quote(self.s3['bucket'])}.{parts.netloc}"
        return [virtual_origin, endpoint_origin] if self.s3["style"] == "virtual" else [endpoint_origin, virtual_origin]
