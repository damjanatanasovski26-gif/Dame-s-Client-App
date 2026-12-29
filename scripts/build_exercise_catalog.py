"""Build exercise_library/catalog.json from a TalkToFit checkout.

    python scripts/build_exercise_catalog.py <path to talktofit-3d-exercises>

TalkToFit (github.com/cihataykas/talktofit-3d-exercises, MIT) ships data/catalog.json with names,
muscles and form mistakes, and one 3D clip per exercise and body. The catalog has no equipment,
so it is read from each clip's header: the prop held in the hands (bar, dumbbell...) and the gym
machines placed around the body (cable column, Smith machine...). The 3D files themselves are not
kept in this repository: scripts/upload_exercise_data.py puts them in the storage bucket.
"""

import json
import os
import re
import shutil
import struct
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT_DIR = os.path.join(ROOT, "exercise_library")

# TalkToFit groups its clips in "sets"; these become the app's movement categories.
CATEGORIES = {
    "a_squat": "squat",
    "b_lunge": "lunge",
    "c_legs": "legs",
    "c_pull": "arms",  # a single dumbbell curl
    "d_hinge": "hinge",
    "e_glutes": "glutes",
    "f_bench": "bench",
    "g_push": "push",
    "h_press": "press",
    "i_raise": "raise",
    "j_arms": "arms",
    "k_rows": "rows",
    "l_pulls": "pulls",
    "m_core": "core",
    "n_power": "power",
    "p_straps": "suspension",
    "q_mobility": "mobility",
    "r_cardio": "cardio",
}

BARBELL_PROPS = {"bar", "bar-heavy", "bar-light", "bar-empty", "cambered", "ez", "trapbar"}
DUMBBELL_PROPS = {"dumbbell", "dumbbell-small", "goblet-dumbbell", "cup-dumbbell"}
KETTLEBELL_PROPS = {"kettlebell", "kettlebell-rack", "goblet-kettlebell", "swing-bell-R"}
PLATE_PROPS = {"plate-front", "pinch-plate"}
CARDIO_MACHINES = ("gym-treadmill", "gym-rower", "gym-stair-climber", "gym-air-bike")
# Benches hold the body; they don't decide the equipment.
BENCHES = ("gym-bench", "gym-ab-bench", "gym-olympic-", "gym-military-bench", "gym-preacher-curl-bench")


def clip_header(path):
    with open(path, "rb") as fh:
        head = fh.read(8)
        if head[:4] != b"TTF1":
            raise ValueError(f"{path} is not a TTF1 clip")
        start = struct.unpack("<I", head[4:8])[0]
        return json.loads(fh.read(start - 8).decode("utf-8").rstrip("\x00 "))


def machine_base(name):
    return re.sub(r"-\d+$", "", name)


def equipment_for(exercise_id, header):
    words = set(exercise_id.split("-"))
    prop = header.get("prop")
    machines = {machine_base(p[0]) for p in header.get("pieces") or []}
    machines |= {machine_base(r) for r in header.get("rigid") or []}
    machines = {m for m in machines if m.startswith("gym-") and not m.startswith(BENCHES)}

    if "cable" in words:
        return "cable"
    # A few machines (assisted pull-up...) are drawn with a cable column; the name says machine.
    if machines and words & {"machine", "lever", "selectorized"}:
        return "smith" if "smith" in words else "machine"
    if "gym-cable-column" in machines:
        return "cable"
    if "gym-smith-machine" in machines or "smith" in words:
        return "smith"
    if any(m.startswith(CARDIO_MACHINES) for m in machines):
        return "cardio"
    if machines:
        return "machine"
    if prop in BARBELL_PROPS:
        return "barbell"
    if prop in DUMBBELL_PROPS:
        return "dumbbell"
    if prop in KETTLEBELL_PROPS:
        return "kettlebell"
    if prop in PLATE_PROPS:
        return "plate"
    if prop:  # medicine ball, loaded backpack
        return "other"
    if "suspension" in words:
        return "suspension"
    if words & {"band", "banded"}:
        return "band"
    if words & {"machine", "lever", "selectorized"}:
        return "machine"
    return "bodyweight"


def source_commit(repo):
    try:
        out = subprocess.run(["git", "-C", repo, "rev-parse", "HEAD"], capture_output=True, text=True, check=True)
        return out.stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    repo = os.path.abspath(sys.argv[1])
    data = os.path.join(repo, "data")
    with open(os.path.join(data, "catalog.json"), encoding="utf-8") as fh:
        catalog = json.load(fh)

    exercises = []
    for item in catalog:
        ex_id = item["id"]
        if not re.fullmatch(r"[a-z0-9-]+", ex_id):
            raise SystemExit(f"Unexpected exercise id {ex_id!r}")
        header = clip_header(os.path.join(data, "clips", f"{ex_id}-male.bin"))
        if not os.path.exists(os.path.join(data, "clips", f"{ex_id}-female.bin")):
            raise SystemExit(f"{ex_id} has no female clip")
        exercises.append({
            "id": ex_id,
            "name": item["name"],
            "category": CATEGORIES[item["set"]],
            "equipment": equipment_for(ex_id, header),
            "muscles": [{"name": m["name"], "share": round(float(m["share"]), 2)} for m in item["muscles"]],
            "mistakes": [{"id": m["id"], "label": m["label"], "region": m["region"]} for m in item.get("mistakes") or []],
        })

    os.makedirs(os.path.join(OUT_DIR, "licenses"), exist_ok=True)
    payload = {
        "source": {
            "name": "TalkToFit 3D Exercises",
            "url": "https://github.com/cihataykas/talktofit-3d-exercises",
            "commit": source_commit(repo),
            "license": "MIT",
        },
        "exercises": exercises,
    }
    # One exercise per line keeps the diff readable when the catalog is rebuilt.
    lines = [json.dumps(e, ensure_ascii=False, separators=(",", ":")) for e in exercises]
    with open(os.path.join(OUT_DIR, "catalog.json"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write('{"source":' + json.dumps(payload["source"], separators=(",", ":")) + ',\n"exercises":[\n')
        fh.write(",\n".join(lines))
        fh.write("\n]}\n")

    shutil.copyfile(os.path.join(repo, "LICENSE"), os.path.join(OUT_DIR, "licenses", "talktofit.txt"))
    shutil.copyfile(os.path.join(data, "equipment", "gym3d-LICENSE.txt"), os.path.join(OUT_DIR, "licenses", "gym3d.txt"))

    counts = {}
    for e in exercises:
        counts[e["equipment"]] = counts.get(e["equipment"], 0) + 1
    print(f"{len(exercises)} exercises written to exercise_library/catalog.json")
    print("Equipment:", ", ".join(f"{k} {v}" for k, v in sorted(counts.items(), key=lambda kv: -kv[1])))


if __name__ == "__main__":
    main()
