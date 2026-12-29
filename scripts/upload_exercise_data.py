"""Upload TalkToFit's 3D files to the exercise storage bucket.

    python scripts/upload_exercise_data.py <path to talktofit-3d-exercises> [--cors https://your.app] [--dry-run]

Reads the bucket from the environment (or .env): EXERCISE_S3_BUCKET, EXERCISE_S3_ENDPOINT,
EXERCISE_S3_ACCESS_KEY_ID, EXERCISE_S3_SECRET_ACCESS_KEY, optional EXERCISE_S3_REGION
(default auto) and EXERCISE_S3_PREFIX (default talktofit/v1). Uploading needs the
full-access key pair, not the read-only one the app uses.

Only the files the 3D player loads are sent (clips, rigs, equipment, skins). A file already in
the bucket with the same size is skipped, so the script can be run again after a failure.
--cors sets the bucket's browser-access rule so pages on those origins may load the files.
"""

import argparse
import os
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import exercise_library  # noqa: E402

CACHE_CONTROL = "public, max-age=31536000, immutable"


def load_env_file(path):
    if not os.path.exists(path):
        return
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def wanted_files(data_dir):
    for folder in ("clips", "rigs", "equipment", "skins"):
        base = os.path.join(data_dir, folder)
        for name in sorted(os.listdir(base)):
            rel = f"{folder}/{name}"
            if exercise_library.asset_path_ok(rel):
                yield rel, os.path.join(base, name)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("repo", help="TalkToFit checkout (the folder that holds data/)")
    parser.add_argument("--cors", nargs="+", metavar="ORIGIN", help="origins allowed to load the files, e.g. https://your.app")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--workers", type=int, default=12)
    args = parser.parse_args()

    load_env_file(os.path.join(ROOT, ".env"))
    # Uploading needs write access: use the full pair even if the read-only one is set.
    env = {k: v for k, v in os.environ.items() if not k.startswith("READ_ONLY_")}
    settings = exercise_library.s3_settings(env)
    if not settings:
        raise SystemExit("No bucket configured: set EXERCISE_S3_BUCKET, EXERCISE_S3_ENDPOINT, "
                         "EXERCISE_S3_ACCESS_KEY_ID and EXERCISE_S3_SECRET_ACCESS_KEY (see the docstring).")
    storage = exercise_library.ExerciseStorage(s3=settings)
    s3 = storage._s3_client()
    bucket = settings["bucket"]

    data_dir = os.path.join(os.path.abspath(args.repo), "data")
    files = list(wanted_files(data_dir))
    total_bytes = sum(os.path.getsize(p) for _, p in files)
    print(f"{len(files)} files, {total_bytes / 1e6:.0f} MB, to s3://{bucket}/{settings['prefix']}/")

    existing = {}
    paginator = s3.get_paginator("list_objects_v2")
    for page in paginator.paginate(Bucket=bucket, Prefix=settings["prefix"] + "/"):
        for obj in page.get("Contents", []):
            existing[obj["Key"]] = obj["Size"]
    todo = [(rel, p) for rel, p in files if existing.get(storage.object_key(rel)) != os.path.getsize(p)]
    print(f"{len(files) - len(todo)} already there, {len(todo)} to upload")

    if args.dry_run:
        for rel, _ in todo[:20]:
            print("  would upload", rel)
    else:
        def upload(rel, path):
            ext = os.path.splitext(rel)[1]
            s3.upload_file(path, bucket, storage.object_key(rel), ExtraArgs={
                "ContentType": exercise_library.CONTENT_TYPES.get(ext, "application/octet-stream"),
                "CacheControl": CACHE_CONTROL,
            })
            return rel

        done = 0
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            futures = [pool.submit(upload, rel, p) for rel, p in todo]
            for future in as_completed(futures):
                future.result()
                done += 1
                if done % 100 == 0 or done == len(todo):
                    print(f"  {done}/{len(todo)}")

    if args.cors:
        rule = {"CORSRules": [{
            "AllowedOrigins": args.cors,
            "AllowedMethods": ["GET", "HEAD"],
            "AllowedHeaders": ["*"],
            "MaxAgeSeconds": 86400,
        }]}
        if args.dry_run:
            print("would set CORS:", rule)
        else:
            s3.put_bucket_cors(Bucket=bucket, CORSConfiguration=rule)
            print("CORS set for", ", ".join(args.cors))
    print("Done.")


if __name__ == "__main__":
    main()
