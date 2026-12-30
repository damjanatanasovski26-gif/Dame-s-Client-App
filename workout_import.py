"""Import a client's workout history from Lyfta or Hevy into Train.

The export (CSV, or Excel for Lyfta) has one row per set. Rows are grouped back into workouts by
start time and title, and each exercise name is matched to the exercise library. Hevy writes
"Bench Press (Barbell)", Lyfta "Barbell Bench Press". Names it can't match for sure are listed on
a review page, where they can be changed or skipped. When the coach picks one there, the choice is
remembered for every later import.

Importing again adds only workouts that aren't there yet: each imported workout keeps a key made
from its app, start time and title. Records are worked out again over the client's whole history
in date order afterwards, so a PR means the same whether a workout was imported or logged here.

The Strength tab's own importer (StrengthLogEntry) is separate and unchanged.

Imported at the end of app.py, after workouts.py.
"""

import re
import unicodedata
from datetime import datetime, timedelta, timezone

from flask import abort, redirect, render_template, request, url_for

import exercise_library
from app import (
    APP_TZ, app, current_user, db, detect_strength_export_source, get_row_value, is_admin, login_required,
    parse_decimal_text, parse_strength_export_datetime, read_strength_csv_rows, read_strength_workbook_rows,
    strength_upload_is_workbook, t, to_local, utc_now,
)
from training import (
    MAX_EXERCISES, MAX_SETS, NOTE_MAX, clean_name, is_personal, library_client, library_title, maker, picker_rows,
)
from workouts import MAX_SECONDS, Workout, WorkoutSet, set_metrics

MAX_FILE_BYTES = 15 * 1024 * 1024
MAX_ROWS = 200_000
MAX_WORKOUTS = 5_000
MAX_KG = 1_000
MAX_REPS = 1_000
LBS = 0.453592
SOURCES = {"lyfta": "Lyfta", "hevy": "Hevy"}
app.jinja_env.globals["import_sources"] = SOURCES


# =========================
# Models
# =========================
class ExerciseAlias(db.Model):
    """A name from another app (normalised) that the coach matched to a library exercise."""
    __tablename__ = "exercise_alias"
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(200), nullable=False, unique=True)
    exercise_id = db.Column(db.String(80), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utc_now)


class WorkoutImport(db.Model):
    """An uploaded export waiting on the review page."""
    __tablename__ = "workout_import"
    id = db.Column(db.Integer, primary_key=True)
    client_id = db.Column(db.Integer, db.ForeignKey("client.id"), nullable=False, index=True)
    user_id = db.Column(db.Integer, nullable=True)
    source = db.Column(db.String(10), nullable=False)
    filename = db.Column(db.String(255), nullable=False, default="")
    payload = db.Column(db.JSON, nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utc_now)


def delete_client_imports(client_id):
    WorkoutImport.query.filter_by(client_id=client_id).delete(synchronize_session=False)


# =========================
# Matching names to the library
# =========================
ABBREVIATIONS = {
    "db": "dumbbell", "dbs": "dumbbell", "dumbell": "dumbbell", "dumbells": "dumbbell", "bb": "barbell",
    "kb": "kettlebell", "bw": "bodyweight", "ohp": "overhead press", "rdl": "romanian deadlift",
    "rdls": "romanian deadlift", "sldl": "stiff leg deadlift", "ezbar": "ez bar",
    "pullup": "pull up", "pullups": "pull up", "pushup": "push up", "pushups": "push up", "chinup": "chin up",
    "chinups": "chin up", "situp": "sit up", "situps": "sit up", "pulldowns": "pulldown",
    "pushdowns": "pushdown", "flye": "fly", "flyes": "fly", "flies": "fly", "skullcrushers": "skullcrusher",
    "triceps": "tricep", "biceps": "bicep", "calves": "calf", "lats": "lat", "abs": "ab", "1": "single",
    "one": "single", "alternate": "alternating", "lever": "machine", "dumbbells": "dumbbell", "kettlebells": "kettlebell",
}
PHRASES = (
    ("pull up", "pullup"), ("push up", "pushup"), ("chin up", "chinup"), ("sit up", "situp"),
    ("pull down", "pulldown"), ("push down", "pushdown"), ("skull crusher", "skullcrusher"),
    ("t bar", "tbar"), ("trap bar", "trapbar"), ("ez bar", "ezbar"),
    ("e z bar", "ezbar"), ("smith machine", "smith"), ("bicep curl", "curl"), ("pec deck", "pecdeck"),
)
# Words that say little about the movement: left out when names are compared loosely.
FILLER = {"with", "the", "a", "on", "to", "and", "of", "for", "grip", "attachment", "exercise", "standard"}
# Hevy's "(Equipment)" and what the library calls that equipment.
EQUIPMENT_WORDS = {
    "barbell": ("barbell",), "dumbbell": ("dumbbell",), "cable": ("cable", "machine"),
    "machine": ("machine", "cable", "plate"), "smith": ("smith",), "kettlebell": ("kettlebell",),
    "band": ("band",), "bodyweight": ("bodyweight",), "weighted": ("bodyweight",), "assisted": ("bodyweight", "machine"),
    "ezbar": ("barbell",), "plate": ("plate", "machine"), "trapbar": ("barbell", "other"),
    "suspension": ("suspension",), "landmine": ("barbell", "other"), "machine plate": ("machine", "plate"),
    "resistance band": ("band",),
}
# Common names in Lyfta and Hevy that the library calls something else. Keys are normalised;
# values are library names (a test checks every one exists).
SYNONYMS = {
    "dumbbell shoulder press": "Dumbbell Seated Overhead Press",
    "seated dumbbell shoulder press": "Dumbbell Seated Overhead Press",
    "dumbbell seated shoulder press": "Dumbbell Seated Overhead Press",
    "dumbbell overhead press": "Standing Dumbbell Overhead Press",
    "shoulder press": "Selectorized Overhead Press Machine",
    "machine shoulder press": "Selectorized Overhead Press Machine",
    "machine seated shoulder press": "Selectorized Overhead Press Machine",
    "military press": "Barbell Overhead Press",
    "barbell military press": "Barbell Overhead Press",
    "standing military press": "Barbell Overhead Press",
    "barbell shoulder press": "Barbell Overhead Press",
    "overhead press": "Barbell Overhead Press",
    "seated military press": "Seated Barbell Military Press",
    "barbell seated overhead press": "Seated Barbell Military Press",
    "seated barbell overhead press": "Seated Barbell Military Press",
    "smith shoulder press": "Smith Machine Seated Overhead Press",
    "curl": "Dumbbell Curl",
    "cable curl": "Cable Bar Curl",
    "machine curl": "Machine Preacher Curl",
    "ezbar curl": "EZ Bar Curl",
    "barbell preacher curl": "EZ Bar Preacher Curl",
    "ezbar preacher curl": "EZ Bar Preacher Curl",
    "preacher curl": "EZ Bar Preacher Curl",
    "hammer curl": "Dumbbell Hammer Curl",
    "cable hammer curl": "Cable Rope Hammer Curl",
    "rope hammer curl": "Cable Rope Hammer Curl",
    "incline curl": "Dumbbell Incline Curl",
    "incline dumbbell curl": "Dumbbell Incline Curl",
    "reverse curl": "Reverse Grip Barbell Curl",
    "barbell reverse curl": "Reverse Grip Barbell Curl",
    "tricep pushdown": "Cable Bar Pushdown",
    "cable tricep pushdown": "Cable Bar Pushdown",
    "cable pushdown": "Cable Bar Pushdown",
    "pushdown": "Cable Bar Pushdown",
    "tricep rope pushdown": "Cable Rope Pushdown",
    "rope pushdown": "Cable Rope Pushdown",
    "cable rope pushdown": "Cable Rope Pushdown",
    "rope tricep pushdown": "Cable Rope Pushdown",
    "cable tricep rope pushdown": "Cable Rope Pushdown",
    "cable pushdown rope": "Cable Rope Pushdown",
    "reverse grip tricep pushdown": "Reverse-Grip Tricep Pushdown",
    "overhead tricep extension": "Cable Rope Overhead Tricep Extension",
    "cable overhead tricep extension": "Cable Rope Overhead Tricep Extension",
    "cable tricep extension": "Cable Rope Overhead Tricep Extension",
    "dumbbell tricep extension": "Dumbbell Seated Overhead Tricep Extension",
    "dumbbell overhead tricep extension": "Dumbbell Seated Overhead Tricep Extension",
    "machine tricep extension": "Machine Tricep Extension",
    "skullcrusher": "EZ Bar Skullcrusher",
    "lying tricep extension": "EZ Bar Skullcrusher",
    "barbell lying tricep extension": "Barbell Skullcrusher",
    "tricep kickback": "Dumbbell Tricep Kickback",
    "dip": "Parallel Bar Dips",
    "chest dip": "Parallel Bar Dips",
    "tricep dip": "Parallel Bar Dips",
    "weighted dip": "Parallel Bar Dips",
    "assisted dip": "Machine Dips",
    "face pull": "Cable Rope Face Pulls",
    "cable face pull": "Cable Rope Face Pulls",
    "rope face pull": "Cable Rope Face Pulls",
    "plank": "Front Plank on Elbows",
    "side plank": "Elbow Side Plank",
    "dumbbell row": "Dumbbell Single Arm Row",
    "single arm dumbbell row": "Dumbbell Single Arm Row",
    "dumbbell bent over row": "Dumbbell Row Bilateral",
    "bent over row": "Barbell Bent Over Row",
    "barbell row": "Barbell Bent Over Row",
    "tbar row": "Landmine T Bar Rows",
    "chest supported tbar row": "Chest-Supported T-Bar Row",
    "seated cable row": "Machine Seated Cable Row",
    "cable seated row": "Machine Seated Cable Row",
    "seated row": "Machine Seated Cable Row",
    "cable row": "Machine Seated Cable Row",
    "seated cable row v": "Machine Seated Cable Row",
    "seated cable row v bar": "Machine Seated Cable Row",
    "seated cable row bar": "Machine Seated Cable Row",
    "seated cable row wide": "Wide-Grip Seated Cable Row",
    "machine seated row": "Machine Neutral Row",
    "machine row": "Machine Neutral Row",
    "iso lateral row": "Hammer Strength Iso-Lateral Row",
    "machine iso lateral row": "Hammer Strength Iso-Lateral Row",
    "lat pulldown close": "Narrow Pulldown",
    "close lat pulldown": "Narrow Pulldown",
    "lat pulldown narrow": "Narrow Pulldown",
    "close pulldown": "Narrow Pulldown",
    "lat pulldown wide": "Wide-Grip Lat Pulldown",
    "wide lat pulldown": "Wide-Grip Lat Pulldown",
    "single arm lat pulldown": "Single-Arm Lat Pulldown",
    "machine lat pulldown": "Machine Pulldown",
    "cable lat pulldown": "Lat Pulldown",
    "pulldown": "Lat Pulldown",
    "straight arm pulldown": "Straight-Arm Lat Pulldown",
    "cable straight arm pulldown": "Straight-Arm Lat Pulldown",
    "assisted pullup": "Machine Assisted Pull Up",
    "machine assisted pullup": "Machine Assisted Pull Up",
    "wide pullup": "Wide-Grip Pull-Up",
    "neutral pullup": "Neutral-Grip Pull-Up",
    "weighted chinup": "Chin Ups",
    "goblet squat": "Dumbbell Goblet Squat",
    "kettlebell goblet squat": "Kettlebell Goblet Squat",
    "squat": "Barbell Squat",
    "back squat": "Barbell Squat",
    "barbell full squat": "Barbell Squat",
    "barbell back squat": "Barbell Squat",
    "barbell front squat": "Front Squat",
    "hack squat": "Machine Hack Squat",
    "smith squat": "Smith Machine Squat",
    "leg press": "Machine Leg Press",
    "single leg press": "Single-Leg Press",
    "leg extension": "Machine Leg Extension",
    "leg curl": "Lying Leg Curl",
    "machine leg curl": "Lying Leg Curl",
    "machine lying leg curl": "Lying Leg Curl",
    "machine seated leg curl": "Seated Leg Curl",
    "hamstring curl": "Lying Leg Curl",
    "deadlift": "Barbell Deadlift",
    "conventional deadlift": "Barbell Deadlift",
    "romanian deadlift": "Barbell Romanian Deadlift",
    "dumbbell romanian deadlift": "Dumbbell Stiff Leg Deadlift",
    "stiff leg deadlift": "Barbell Stiff Leg Deadlifts",
    "trapbar deadlift": "Trap Bar Deadlift",
    "hex bar deadlift": "Trap Bar Deadlift",
    "barbell sumo deadlift": "Sumo Deadlift",
    "hip thrust": "Barbell Hip Thrust",
    "glute bridge": "Glute Bridge",
    "barbell glute bridge": "Barbell Glute Bridge",
    "hip abduction": "Machine Hip Abduction",
    "hip adduction": "Machine Hip Adduction",
    "lunge": "Forward Lunge",
    "dumbbell lunge": "Dumbbell Alternating Forward Lunge",
    "barbell lunge": "Alternating Barbell Forward Lunges",
    "walking lunge": "Walking Lunge",
    "split squat": "Barbell Split Squat",
    "dumbbell split squat": "Dumbbell Goblet Split Squat",
    "bulgarian split squat": "Bulgarian Split Squat",
    "calf raise": "Standing Calf Raise (Machine)",
    "standing calf raise": "Standing Calf Raise (Machine)",
    "machine calf raise": "Standing Calf Raise (Machine)",
    "seated calf raise": "Seated Calf Raise",
    "machine seated calf raise": "Machine Seated Calf Raise",
    "leg press calf raise": "Calf Press",
    "calf press": "Calf Press",
    "smith calf raise": "Smith Machine Calf Raise",
    "shrug": "Dumbbell Shrug",
    "smith shrug": "Smith Machine Standing Shrugs",
    "trapbar shrug": "Trap Bar Shrug",
    "bench press": "Barbell Bench Press",
    "flat bench press": "Barbell Bench Press",
    "barbell flat bench press": "Barbell Bench Press",
    "incline bench press": "Barbell Incline Bench Press",
    "decline bench press": "Decline Barbell Bench Press",
    "close bench press": "Barbell Close Grip Bench Press",
    "barbell close bench press": "Barbell Close Grip Bench Press",
    "dumbbell flat bench press": "Dumbbell Bench Press",
    "incline dumbbell press": "Dumbbell Incline Bench Press",
    "dumbbell incline press": "Dumbbell Incline Bench Press",
    "dumbbell press": "Dumbbell Bench Press",
    "smith bench press": "Smith Machine Bench Press",
    "smith incline bench press": "Smith Machine Incline Bench Press",
    "chest press": "Machine Chest Press",
    "incline chest press": "Incline Machine Chest Press",
    "machine incline chest press": "Incline Machine Chest Press",
    "chest fly": "Dumbbell Chest Fly",
    "dumbbell fly": "Dumbbell Chest Fly",
    "incline dumbbell fly": "Dumbbell Incline Chest Fly",
    "machine fly": "Machine Pec Fly",
    "machine chest fly": "Machine Pec Fly",
    "pecdeck": "Machine Pec Fly",
    "butterfly": "Machine Pec Fly",
    "butterfly pecdeck": "Machine Pec Fly",
    "cable fly": "Cable Pec Fly",
    "cable chest fly": "Cable Pec Fly",
    "cable crossover": "Cable Pec Fly",
    "cable fly crossover": "Cable Pec Fly",
    "low cable fly": "Cable Low-to-High Fly",
    "cable low to high fly": "Cable Low-to-High Fly",
    "high cable fly": "Cable High-to-Low Fly",
    "cable high to low fly": "Cable High-to-Low Fly",
    "lateral raise": "Dumbbell Lateral Raise",
    "side lateral raise": "Dumbbell Lateral Raise",
    "dumbbell side lateral raise": "Dumbbell Lateral Raise",
    "cable lateral raise": "Cable Low Single Arm Lateral Raise",
    "single arm cable lateral raise": "Cable Low Single Arm Lateral Raise",
    "seated lateral raise": "Dumbbell Seated Lateral Raises",
    "front raise": "Dumbbell Front Raise",
    "reverse fly": "Dumbbell Rear Delt Fly",
    "dumbbell reverse fly": "Dumbbell Rear Delt Fly",
    "rear delt fly": "Dumbbell Rear Delt Fly",
    "bent over reverse fly": "Dumbbell Rear Delt Fly",
    "cable reverse fly": "Cable Crossover Rear Delt Fly",
    "cable rear delt fly": "Cable Crossover Rear Delt Fly",
    "upright row": "Barbell Upright Row",
    "arnold press": "Arnold Press",
    "dumbbell arnold press": "Arnold Press",
    "crunch": "Crunches",
    "cable crunch": "Kneeling Cable Crunch",
    "kneeling cable crunch": "Kneeling Cable Crunch",
    "machine ab crunch": "Machine Crunch",
    "ab crunch machine": "Machine Crunch",
    "bicycle crunch": "Bicycle Crunches",
    "leg raise": "Lying Straight Leg Raise",
    "lying leg raise": "Lying Straight Leg Raise",
    "knee raise": "Captain's Chair Knee Raise",
    "captain chair knee raise": "Captain's Chair Knee Raise",
    "hanging knee raise": "Hanging Knee Raises",
    "russian twist": "Bodyweight Russian Twist",
    "back extension": "Back Extension",
    "hyperextension": "Back Extension",
    "back hyperextension": "Back Extension",
    "reverse hyperextension": "Reverse Hyperextension",
    "good morning": "Good Mornings",
    "farmer walk": "Dumbbell Farmer Carry",
    "farmer carry": "Dumbbell Farmer Carry",
    "pullover": "Dumbbell Pullover",
    "cable pullover": "Cable Rope Pullover",
    "pushup": "Push Up",
    "knee pushup": "Bodyweight Knee Push Ups",
    "diamond pushup": "Diamond Push Ups",
    "inverted row": "Inverted Row",
    "thruster": "Barbell Thruster",
    "clean and press": "Barbell Clean And Press",
    "power clean": "Power Clean - no overhead press",
    "rack pull": "Barbell Rack Pull",
    "zottman curl": "Zottman Curl",
    "spider curl": "Spider Curl",
    "concentration curl": "Dumbbell Concentration Curl",
    "wrist curl": "Dumbbell Wrist Curl",
}
# When a name without equipment fits several library exercises ("russian twist": bodyweight or
# dumbbell), the first equipment here wins.
EQUIPMENT_PREFERENCE = ("bodyweight", "barbell", "dumbbell", "cable", "machine", "smith", "kettlebell", "plate",
                        "band", "other", "suspension", "cardio")


def _singular(word):
    if len(word) < 3 or word.endswith("ss") or word in ("press", "abs", "plus", "triceps", "biceps"):
        return word
    if word.endswith("ies") and len(word) > 4:
        return word[:-3] + "y"
    if word.endswith(("ches", "shes", "sses", "xes")):
        return word[:-2]
    if word.endswith("ves"):
        return word[:-3] + "f"
    if word.endswith("s"):
        return word[:-1]
    return word


def normalize(name):
    """A loose form of an exercise name for comparing: "DB Bench-Presses" -> "dumbbell bench press"."""
    text = unicodedata.normalize("NFKD", str(name or "")).encode("ascii", "ignore").decode().lower()
    text = text.replace("&", " and ").replace("'", "")
    text = re.sub(r"[^a-z0-9]+", " ", text)
    words = []
    for word in text.split():
        words.extend(ABBREVIATIONS.get(word, word).split())
    text = " ".join(_singular(w) for w in words)
    for a, b in PHRASES:
        text = re.sub(rf"\b{a}\b", b, text)
    return re.sub(r"\s+", " ", text).strip()


def _bag(text):
    return " ".join(sorted(w for w in text.split() if w not in FILLER))


class Matcher:
    """Looks up a library exercise for a name from Lyfta or Hevy. Built once per import."""

    def __init__(self):
        self.exercises = exercise_library.all_exercises()
        self.by_id = {e["id"]: e for e in self.exercises}
        by_name = {e["name"]: e["id"] for e in self.exercises}
        self.exact, self.bags, self.bare = {}, {}, {}
        rank = {eq: i for i, eq in enumerate(EQUIPMENT_PREFERENCE)}
        ordered = sorted(self.exercises, key=lambda e: (rank.get(e["equipment"], 99), len(e["name"])))
        for e in ordered:
            key = normalize(e["name"])
            self.exact.setdefault(key, e["id"])
            self.bags.setdefault(_bag(key), e["id"])
            words = key.split()
            # The name without its leading equipment word: "dumbbell concentration curl" -> "concentration curl".
            if len(words) > 2 and words[0] in EQUIPMENT_WORDS:
                self.bare.setdefault(" ".join(words[1:]), e["id"])
        self.synonyms = {k: by_name[v] for k, v in SYNONYMS.items() if v in by_name}
        self.aliases = {a.name: a.exercise_id for a in ExerciseAlias.query.all() if a.exercise_id in self.by_id}
        self.staples = set(exercise_library.staple_ids())
        self.tokens = [(e["id"], set(w for w in normalize(e["name"]).split() if w not in FILLER), e)
                       for e in self.exercises]

    def _lookup(self, key):
        lean = " ".join(w for w in key.split() if w not in FILLER)
        for table in (self.aliases, self.exact, self.synonyms, self.bare):
            for k in (key, lean):
                if k in table:
                    return table[k]
        return self.bags.get(_bag(key))

    def _fits(self, exercise_id, equipment):
        return not equipment or self.by_id[exercise_id]["equipment"] in EQUIPMENT_WORDS.get(equipment, (equipment,))

    @staticmethod
    def split(name):
        """"Lat Pulldown - Close Grip (Cable)" -> ("lat pulldown close", "cable")."""
        raw = str(name or "")
        equipment = None
        extra = []
        for inside in re.findall(r"\(([^)]*)\)", raw):
            word = normalize(inside)
            if word in ("other", "none", ""):
                continue
            if word in EQUIPMENT_WORDS:
                equipment = word
            else:
                extra.append(word)
        base = normalize(re.sub(r"\([^)]*\)", " ", raw))
        if extra:
            base = f"{base} {' '.join(extra)}".strip()
        return base, equipment

    def match(self, name):
        """(exercise_id or None, how): how is "sure" or "check" (a best guess to look over)."""
        whole = normalize(name)
        if whole in self.aliases:
            return self.aliases[whole], "sure"
        base, equipment = self.split(name)
        candidates = []
        if equipment:
            candidates.append(f"{equipment} {base}")
        candidates += [base, whole]
        for key in candidates:
            found = self._lookup(key)
            if found and (key != base or self._fits(found, equipment)):
                return found, "sure"
        found = self._lookup(base)
        if found:  # the right movement, but other equipment than the export says
            return found, "check"
        return self._guess(f"{equipment or ''} {base}".split(), equipment)

    def _guess(self, words, equipment):
        want = set(w for w in words if w not in FILLER)
        if not want:
            return None, "missing"
        best, best_score = None, 0.0
        for exercise_id, have, e in self.tokens:
            shared = len(want & have)
            if not shared:
                continue
            score = shared / len(want | have)
            if equipment and self._fits(exercise_id, equipment):
                score += 0.1
            if exercise_id in self.staples:
                score += 0.05
            if score > best_score:
                best, best_score = exercise_id, score
        if best and best_score >= 0.45:
            return best, "check"
        return None, "missing"


# =========================
# Reading the export
# =========================
def _set_type(value):
    text = str(value or "").lower()
    if "warm" in text:
        return "warmup"
    if "drop" in text:
        return "drop"
    if "fail" in text:
        return "failure"
    return "normal"


def _hms(value):
    """Lyfta's "01:02:03" (or a number of seconds) -> seconds."""
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        return int(value)
    if hasattr(value, "hour"):  # Excel gives a time
        return value.hour * 3600 + value.minute * 60 + getattr(value, "second", 0)
    parts = str(value).strip().split(":")
    try:
        numbers = [int(float(p)) for p in parts]
    except ValueError:
        return None
    seconds = 0
    for n in numbers:
        seconds = seconds * 60 + n
    return seconds if len(numbers) > 1 else None


def _to_utc(local):
    return local.replace(tzinfo=APP_TZ).astimezone(timezone.utc).replace(tzinfo=None)


def detect_source(rows):
    source = detect_strength_export_source(rows)
    if source or not rows:
        return source
    keys = {str(k or "").strip().lower() for k in rows[0].keys()}
    if {"title", "start_time", "exercise_title", "reps"} <= keys and "weight_lbs" in keys:
        return "hevy"
    return None


def read_export(uploaded):
    """The uploaded file's rows and which app made it. Raises ValueError with a message to show."""
    filename = uploaded.filename or ""
    uploaded.stream.seek(0, 2)
    size = uploaded.stream.tell()
    uploaded.stream.seek(0)
    if not size:
        raise ValueError(t("That file is empty."))
    if size > MAX_FILE_BYTES:
        raise ValueError(t("That file is too big. The limit is 15 MB."))
    try:
        rows = read_strength_workbook_rows(uploaded) if strength_upload_is_workbook(uploaded, filename) \
            else read_strength_csv_rows(uploaded)
    except Exception:
        raise ValueError(t("Couldn't read that file. Upload the CSV or Excel export from Lyfta or Hevy."))
    if len(rows) > MAX_ROWS:
        raise ValueError(t("That file has too many rows to import at once."))
    source = detect_source(rows)
    if not source:
        raise ValueError(t("That doesn't look like a Lyfta or Hevy export. Upload the workouts CSV from the app's export."))
    return rows, source


def group_workouts(rows, source):
    """Rows (one per set) -> {"workouts": [...], "skipped": n}, oldest workout first.

    Each workout: {"title", "start" (UTC, ISO), "seconds", "note", "key",
                   "exercises": [{"name", "note", "sets": [[kg, reps, type], ...]}]}
    """
    hevy = source == "hevy"
    groups = {}
    skipped = 0
    for row in rows:
        start = parse_strength_export_datetime(get_row_value(row, "start_time" if hevy else "date"))
        name = " ".join(str(get_row_value(row, "exercise_title" if hevy else "exercise") or "").split())[:200]
        if not start or not name:
            continue
        title = " ".join(str(get_row_value(row, "title") or "").split())
        key = (start.replace(second=0, microsecond=0), title)
        workout = groups.get(key)
        if workout is None:
            if len(groups) >= MAX_WORKOUTS:
                continue
            if hevy:
                end = parse_strength_export_datetime(get_row_value(row, "end_time"))
                seconds = int((end - start).total_seconds()) if end and end > start else None
                note = get_row_value(row, "description")
            else:
                seconds = _hms(get_row_value(row, "duration"))
                note = " ".join(str(v) for v in (get_row_value(row, "description"), get_row_value(row, "notes")) if v)
            workout = groups[key] = {"title": title, "local": start, "seconds": seconds,
                                     "note": " ".join(str(note or "").split())[:NOTE_MAX], "exercises": {}}
        reps = parse_decimal_text(get_row_value(row, "reps"))
        if not reps or reps < 1 or reps > MAX_REPS:
            skipped += 1  # timed, distance or empty sets: Train counts reps
            continue
        if hevy:
            kg = parse_decimal_text(get_row_value(row, "weight_kg"))
            if kg is None:
                lbs = parse_decimal_text(get_row_value(row, "weight_lbs"))
                kg = lbs * LBS if lbs is not None else None
        else:
            kg = parse_decimal_text(get_row_value(row, "weight"))
        kg = round(kg, 2) if kg and 0 < kg <= MAX_KG else None
        exercise = workout["exercises"].get(name)
        if exercise is None:
            if len(workout["exercises"]) >= MAX_EXERCISES:
                skipped += 1
                continue
            note = get_row_value(row, "exercise_notes" if hevy else "exercise note")
            exercise = workout["exercises"][name] = {"name": name, "note": " ".join(str(note or "").split())[:NOTE_MAX],
                                                     "sets": []}
        if len(exercise["sets"]) >= MAX_SETS:
            skipped += 1
            continue
        order = parse_decimal_text(get_row_value(row, "set_index")) if hevy else None
        exercise["sets"].append([kg, int(reps), _set_type(get_row_value(row, "set_type", "set type")), order])

    workouts = []
    for (local, title), w in sorted(groups.items(), key=lambda kv: kv[0][0]):
        exercises = []
        for e in w["exercises"].values():
            sets = sorted(e["sets"], key=lambda s: s[3] if s[3] is not None else 0) if hevy else e["sets"]
            exercises.append({"name": e["name"], "note": e["note"], "sets": [s[:3] for s in sets]})
        if not exercises:
            continue
        set_count = sum(len(e["sets"]) for e in exercises)
        seconds = w["seconds"] if w["seconds"] and w["seconds"] > 0 else set_count * 150
        workouts.append({
            "title": title, "start": _to_utc(w["local"]).isoformat(), "seconds": max(60, min(MAX_SECONDS, seconds)),
            "note": w["note"], "key": f"{source}:{w['local'].strftime('%Y-%m-%dT%H:%M')}:{title}"[:200],
            "exercises": exercises,
        })
    return {"workouts": workouts, "skipped": skipped}


def build_payload(rows, source):
    data = group_workouts(rows, source)
    matcher = Matcher()
    counts = {}
    for w in data["workouts"]:
        for e in w["exercises"]:
            counts[e["name"]] = counts.get(e["name"], 0) + len(e["sets"])
    names = []
    for name, sets in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0].lower())):
        exercise_id, how = matcher.match(name)
        names.append({"name": name, "sets": sets, "match": exercise_id, "how": how})
    data["names"] = names
    return data


# =========================
# Saving
# =========================
def existing_keys(client_id):
    return {k for (k,) in db.session.query(Workout.import_key)
            .filter(Workout.client_id == client_id, Workout.import_key.isnot(None))}


def recompute_records(client_id):
    """Mark records again over the client's whole history, oldest first (see workouts.mark_records)."""
    workouts = (Workout.query.filter(Workout.client_id == client_id, Workout.finished_at.isnot(None))
                .order_by(Workout.finished_at, Workout.id).all())
    sets = {}
    for s in (WorkoutSet.query.filter_by(client_id=client_id)
              .order_by(WorkoutSet.exercise_index, WorkoutSet.position, WorkoutSet.id)):
        sets.setdefault(s.workout_id, []).append(s)
    best = {}
    for w in workouts:
        rows = sets.get(w.id, [])
        seen_before = {s.exercise_id for s in rows if s.exercise_id in best}
        broken = set()
        for s in rows:
            running = best.setdefault(s.exercise_id, {})
            records = []
            if s.set_type != "warmup":
                for key, value in set_metrics(s.kg, s.reps).items():
                    if value > running.get(key, 0):
                        running[key] = value
                        if s.exercise_id in seen_before:
                            records.append(key)
                            broken.add((s.exercise_index, key))
            joined = ",".join(records)
            if s.records != joined:
                s.records = joined
        if w.record_count != len(broken):
            w.record_count = len(broken)


def apply_import(client, pending, choices):
    """Save the pending import's workouts. choices: {name: exercise_id or ""}. Returns (added, already)."""
    payload = pending.payload
    have = existing_keys(client.id)
    added = already = 0
    by = maker()
    user = current_user()
    for w in payload["workouts"]:
        if w["key"] in have:
            already += 1
            continue
        exercises = [e for e in w["exercises"] if choices.get(e["name"])]
        if not exercises:
            continue
        start = datetime.fromisoformat(w["start"])
        finished = start + timedelta(seconds=w["seconds"])
        workout = Workout(
            client_id=client.id, routine_id=None, started_by_user_id=user.id if user else None, logged_by=by,
            name=clean_name(w["title"], fallback="") or t("Workout"), note=w["note"], started_at=start,
            finished_at=finished, seconds=w["seconds"], updated_at=utc_now(), source=pending.source,
            import_key=w["key"], draft=None,
            exercises=[{"id": choices[e["name"]], "note": e["note"], "rest": 0} for e in exercises],
            volume=round(sum((kg or 0) * reps for e in exercises for kg, reps, _ in e["sets"]), 1),
            set_count=sum(len(e["sets"]) for e in exercises), record_count=0,
        )
        db.session.add(workout)
        db.session.flush()
        for index, e in enumerate(exercises):
            for position, (kg, reps, set_type) in enumerate(e["sets"]):
                db.session.add(WorkoutSet(workout_id=workout.id, client_id=client.id, exercise_id=choices[e["name"]],
                                          exercise_index=index, position=position, set_type=set_type, kg=kg,
                                          reps=reps, records="", finished_at=finished))
        have.add(w["key"])
        added += 1
    db.session.flush()
    recompute_records(client.id)
    return added, already


def own_import(client, import_id):
    pending = db.session.get(WorkoutImport, import_id)
    if not pending or pending.client_id != client.id:
        abort(404)
    return pending


def imported_count(client_id):
    return Workout.query.filter(Workout.client_id == client_id, Workout.source.isnot(None)).count()


# =========================
# Pages
# =========================
@app.route("/train/<int:client_id>/import", methods=["GET", "POST"])
@login_required
def train_import(client_id):
    client = library_client(client_id)
    err = request.args.get("err")
    if request.method == "POST":
        uploaded = request.files.get("export")
        if not uploaded or not uploaded.filename:
            err = t("Choose the export file first.")
        else:
            try:
                rows, source = read_export(uploaded)
                payload = build_payload(rows, source)
            except ValueError as exc:
                err = str(exc)
            else:
                if not payload["workouts"]:
                    err = t("No workouts with sets were found in that file.")
                else:
                    WorkoutImport.query.filter_by(client_id=client.id).delete(synchronize_session=False)
                    user = current_user()
                    pending = WorkoutImport(client_id=client.id, user_id=user.id if user else None, source=source,
                                            filename=(uploaded.filename or "")[:255], payload=payload)
                    db.session.add(pending)
                    db.session.commit()
                    return redirect(url_for("train_import_review", client_id=client.id, import_id=pending.id))
    return render_template(
        "train/import.html",
        nav="train",
        client=client,
        title_text=library_title(client),
        coach_viewing_client=is_admin() and not is_personal(client),
        imported=imported_count(client.id),
        removable=_removable(client).count(),
        err=err,
        msg=request.args.get("msg"),
    )


def _review_rows(payload, matcher):
    rows = []
    for index, n in enumerate(payload["names"]):
        exercise = matcher.by_id.get(n["match"]) if n["match"] else None
        rows.append({"index": index, "name": n["name"], "sets": n["sets"], "how": n["how"] if exercise else "missing",
                     "id": exercise["id"] if exercise else "", "label": exercise["name"] if exercise else "",
                     "equipment": exercise["equipment"] if exercise else ""})
    return rows


@app.route("/train/<int:client_id>/import/<int:import_id>", methods=["GET", "POST"])
@login_required
def train_import_review(client_id, import_id):
    client = library_client(client_id)
    pending = own_import(client, import_id)
    payload = pending.payload
    if request.method == "POST":
        matcher = Matcher()
        choices = {}
        learned = {}
        for index, n in enumerate(payload["names"]):
            picked = (request.form.get(f"ex-{index}") or "").strip()
            if picked and picked in matcher.by_id:
                choices[n["name"]] = picked
                if picked != n["match"]:  # remember only what was changed by hand
                    learned[normalize(n["name"])] = picked
            else:
                choices[n["name"]] = ""
        if is_admin():
            for name, exercise_id in learned.items():
                if not name or len(name) > 200:
                    continue
                alias = ExerciseAlias.query.filter_by(name=name).first()
                if alias:
                    alias.exercise_id = exercise_id
                else:
                    db.session.add(ExerciseAlias(name=name, exercise_id=exercise_id))
        added, already = apply_import(client, pending, choices)
        db.session.delete(pending)
        db.session.commit()
        if added:
            msg = t("Imported 1 workout.") if added == 1 else t("Imported {n} workouts.", n=added)
        else:
            msg = t("Nothing new to import.")
        if already:
            msg += " " + (t("1 was already here.") if already == 1 else t("{n} were already here.", n=already))
        return redirect(url_for("train_history", client_id=client.id, msg=msg))

    matcher = Matcher()
    rows = _review_rows(payload, matcher)
    have = existing_keys(client.id)
    workouts = payload["workouts"]
    new = [w for w in workouts if w["key"] not in have]
    first = to_local(datetime.fromisoformat(workouts[0]["start"])) if workouts else None
    last = to_local(datetime.fromisoformat(workouts[-1]["start"])) if workouts else None
    return render_template(
        "train/import_review.html",
        nav="train",
        no_nav=True,
        client=client,
        pending=pending,
        source_label=SOURCES.get(pending.source, pending.source),
        rows=rows,
        sure=[r for r in rows if r["how"] == "sure"],
        check=[r for r in rows if r["how"] == "check"],
        missing=[r for r in rows if r["how"] == "missing"],
        total=len(workouts),
        new_count=len(new),
        already=len(workouts) - len(new),
        set_count=sum(len(e["sets"]) for w in new for e in w["exercises"]),
        skipped=payload.get("skipped", 0),
        first=first,
        last=last,
        picker_rows=picker_rows(),
        muscle_options=[(m, t(m)) for m in exercise_library.MUSCLES],
        equipment_options=[(k, t(v)) for k, v in exercise_library.EQUIPMENT.items()],
    )


@app.route("/train/<int:client_id>/import/<int:import_id>/cancel", methods=["POST"])
@login_required
def train_import_cancel(client_id, import_id):
    client = library_client(client_id)
    db.session.delete(own_import(client, import_id))
    db.session.commit()
    return redirect(url_for("train_import", client_id=client.id))


def _removable(client):
    query = Workout.query.filter(Workout.client_id == client.id, Workout.source.isnot(None))
    if not is_admin():
        query = query.filter(Workout.logged_by == "client")
    return query


@app.route("/train/<int:client_id>/import/remove", methods=["POST"])
@login_required
def train_import_remove(client_id):
    client = library_client(client_id)
    ids = [w.id for w in _removable(client).with_entities(Workout.id)]
    if ids:
        WorkoutSet.query.filter(WorkoutSet.workout_id.in_(ids)).delete(synchronize_session=False)
        Workout.query.filter(Workout.id.in_(ids)).delete(synchronize_session=False)
        db.session.flush()
        recompute_records(client.id)
        db.session.commit()
    msg = t("Removed 1 imported workout.") if len(ids) == 1 else t("Removed {n} imported workouts.", n=len(ids))
    return redirect(url_for("train_import", client_id=client.id, msg=msg))
