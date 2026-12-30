"""Workouts: training live, then history and personal records (Lyfta/Hevy-style).

A workout starts from a routine (its exercises and planned sets are copied in) or empty. While
it runs, the whole session is kept as JSON on the row (`draft`) and saved as you go, so a
reload, a lost connection or another device carries on where it was. Finishing turns the
checked sets into WorkoutSet rows, which history, the "previous" column and records query.

Records, per exercise, counted from sets that are not warm-ups: heaviest weight, best estimated
1RM (Epley), best set volume (kg x reps) and, for sets done without weight, most reps. A set
earns a record when it beats every earlier set of that exercise, earlier sets in the same
workout included. The first time an exercise is logged earns none: there is nothing to beat
yet. The live page works records out the same way, so what it shows is what gets saved.

Imported at the end of app.py, after training.py.
"""

import json
from datetime import timedelta

from flask import abort, jsonify, redirect, render_template, request, session, url_for

import exercise_library
from app import (
    Client, app, current_client_id, current_user, db, get_or_404, is_admin, login_required, month_name,
    personal_client_for, t, to_local, utc_now, weekday_name,
)
from training import (
    MAX_EXERCISES, MAX_SETS, NAME_MAX, NOTE_MAX, REST_CHOICES, SET_TYPES, Routine, _number, clean_name,
    can_edit, fmt_kg, is_personal, library_client, library_title, maker, own_routine, picker_rows,
)

RECORDS = ("weight", "e1rm", "volume", "reps")
DRAFT_MAX_BYTES = 200_000
MAX_SECONDS = 24 * 3600
HISTORY_PAGE = 30


def record_label(key):
    return {
        "weight": t("Heaviest weight"),
        "e1rm": t("Best 1RM"),
        "volume": t("Best set volume"),
        "reps": t("Most reps"),
    }[key]


# =========================
# Models
# =========================
class Workout(db.Model):
    __tablename__ = "workout"
    id = db.Column(db.Integer, primary_key=True)
    client_id = db.Column(db.Integer, db.ForeignKey("client.id"), nullable=False, index=True)
    # The routine it was started from. Not a foreign key: deleting a routine keeps its history.
    routine_id = db.Column(db.Integer, nullable=True, index=True)
    started_by_user_id = db.Column(db.Integer, nullable=True, index=True)
    logged_by = db.Column(db.String(10), nullable=False, default="client")  # "coach" or "client"
    name = db.Column(db.String(NAME_MAX), nullable=False)
    note = db.Column(db.Text, nullable=False, default="")
    started_at = db.Column(db.DateTime, nullable=False, default=utc_now)
    finished_at = db.Column(db.DateTime, nullable=True, index=True)  # null while it runs
    seconds = db.Column(db.Integer, nullable=False, default=0)
    volume = db.Column(db.Float, nullable=False, default=0)
    set_count = db.Column(db.Integer, nullable=False, default=0)
    record_count = db.Column(db.Integer, nullable=False, default=0)
    # Finished: [{"id", "note", "rest"}] in order; the sets are WorkoutSet rows.
    exercises = db.Column(db.JSON, nullable=False, default=list)
    # Running: {"items": [{"id", "rest", "note", "sets": [{"kg", "reps", "type", "done"}]}], "saved": ms}
    draft = db.Column(db.JSON, nullable=True)
    updated_at = db.Column(db.DateTime, nullable=False, default=utc_now)
    # Imported from another app: "lyfta" or "hevy", and the key that stops a second import of the
    # same workout. Null for workouts logged here.
    source = db.Column(db.String(10), nullable=True)
    import_key = db.Column(db.String(200), nullable=True)
    __table_args__ = (db.Index("ix_workout_client_import_key", "client_id", "import_key"),)


class WorkoutSet(db.Model):
    __tablename__ = "workout_set"
    id = db.Column(db.Integer, primary_key=True)
    workout_id = db.Column(db.Integer, db.ForeignKey("workout.id"), nullable=False, index=True)
    client_id = db.Column(db.Integer, db.ForeignKey("client.id"), nullable=False)
    exercise_id = db.Column(db.String(80), nullable=False)
    exercise_index = db.Column(db.Integer, nullable=False, default=0)  # place in the workout's exercises
    position = db.Column(db.Integer, nullable=False, default=0)
    set_type = db.Column(db.String(10), nullable=False, default="normal")
    kg = db.Column(db.Float, nullable=True)
    reps = db.Column(db.Integer, nullable=False)
    records = db.Column(db.String(40), nullable=False, default="")  # e.g. "weight,e1rm"
    finished_at = db.Column(db.DateTime, nullable=False)  # the workout's, for history queries
    __table_args__ = (db.Index("ix_workout_set_client_exercise", "client_id", "exercise_id", "workout_id"),)


def delete_client_workouts(client_id):
    from workout_import import delete_client_imports  # workout_import.py imports this module
    delete_client_imports(client_id)
    WorkoutSet.query.filter_by(client_id=client_id).delete(synchronize_session=False)
    Workout.query.filter_by(client_id=client_id).delete(synchronize_session=False)


# =========================
# Numbers
# =========================
def e1rm(kg, reps):
    if not kg or not reps:
        return None
    return float(kg) if reps == 1 else round(kg * (1 + reps / 30), 1)


def set_metrics(kg, reps):
    """The record values one set counts towards."""
    if not reps:
        return {}
    if kg and kg > 0:
        return {"weight": kg, "e1rm": e1rm(kg, reps), "volume": round(kg * reps, 2)}
    return {"reps": reps}


def record_value(key, value):
    if key == "reps":
        return t("{n} reps", n=value)
    return f"{fmt_kg(round(value, 1))} kg"


def duration_label(seconds):
    minutes = max(0, round((seconds or 0) / 60))
    if minutes < 60:
        return t("{n} min", n=minutes)
    return f"{minutes // 60}h {minutes % 60:02d}m"


def set_line(kg, reps):
    if kg:
        return f"{fmt_kg(kg)} kg × {reps}"
    return f"× {reps}"


def exercise_info(client_id, exercise_ids):
    """For each exercise: the sets from the last workout it was in, and the best values so far.

    {id: {"prev": [[kg, reps, type], ...], "best": {"weight": .., ...}, "seen": bool}}
    """
    ids = sorted({i for i in exercise_ids if i})
    info = {i: {"prev": [], "best": {}, "seen": False} for i in ids}
    if not ids:
        return info
    rows = (WorkoutSet.query.with_entities(WorkoutSet.exercise_id, WorkoutSet.workout_id, WorkoutSet.exercise_index,
                                           WorkoutSet.position, WorkoutSet.set_type, WorkoutSet.kg, WorkoutSet.reps)
            .filter(WorkoutSet.client_id == client_id, WorkoutSet.exercise_id.in_(ids))
            .order_by(WorkoutSet.finished_at, WorkoutSet.workout_id, WorkoutSet.exercise_index, WorkoutSet.position).all())
    latest = {}
    for ex, wid, ex_index, _pos, set_type, kg, reps in rows:
        entry = info[ex]
        entry["seen"] = True
        # Oldest first (by when it was done: imported history has newer ids than it is old), so the
        # last workout seen is the latest. An exercise done twice in it: "previous" follows its
        # first appearance.
        if latest.get(ex, (None,))[0] != wid:
            latest[ex] = (wid, ex_index)
            entry["prev"] = []
        if latest[ex] == (wid, ex_index) and len(entry["prev"]) < MAX_SETS:
            entry["prev"].append([kg, reps, set_type])
        if set_type != "warmup":
            for key, value in set_metrics(kg, reps).items():
                if value > entry["best"].get(key, 0):
                    entry["best"][key] = value
    return info


def mark_records(exercises, info):
    """Set each logged set's records; returns how many records were broken (exercise x kind)."""
    broken = set()
    for index, item in enumerate(exercises):
        entry = info.get(item["id"]) or {}
        if not entry.get("seen"):
            continue
        running = dict(entry.get("best") or {})
        for s in item["sets"]:
            s["records"] = []
            if s["type"] == "warmup":
                continue
            for key, value in set_metrics(s["kg"], s["reps"]).items():
                if value > running.get(key, 0):
                    running[key] = value
                    s["records"].append(key)
                    broken.add((index, key))
    return len(broken)


# =========================
# Cleaning what the page sends
# =========================
def clean_draft(raw):
    if not isinstance(raw, dict) or not isinstance(raw.get("items"), list):
        raise ValueError("draft")
    if len(raw["items"]) > MAX_EXERCISES or len(json.dumps(raw)) > DRAFT_MAX_BYTES:
        raise ValueError("draft")
    saved = raw.get("saved")
    return {"items": raw["items"], "saved": saved if isinstance(saved, (int, float)) else 0,
            "rest": raw.get("rest") if isinstance(raw.get("rest"), dict) else None}


def clean_log(raw):
    """The checked sets of a finished workout, by exercise. Raises ValueError for the user."""
    if not isinstance(raw, list) or len(raw) > MAX_EXERCISES:
        raise ValueError(t("Couldn't save the workout. Try again."))
    out = []
    for entry in raw:
        if not isinstance(entry, dict) or not exercise_library.get_exercise(entry.get("id")):
            raise ValueError(t("One of the exercises isn't in the library any more."))
        sets = []
        for s in (entry.get("sets") or [])[:MAX_SETS]:
            if not isinstance(s, dict) or not s.get("done"):
                continue
            try:
                kg = _number(s.get("kg"), float, 0, 1000)
                reps = _number(s.get("reps"), int, 0, 1000)
            except ValueError:
                raise ValueError(t("Check the kg and reps: use numbers from 0 to 1000."))
            if not reps:
                continue
            sets.append({"kg": kg or None, "reps": reps, "records": [],
                         "type": s.get("type") if s.get("type") in SET_TYPES else "normal"})
        if not sets:
            continue
        rest = entry.get("rest")
        rest = int(rest) if str(rest).isdigit() and int(rest) in REST_CHOICES and int(rest) > 0 else None
        note = " ".join(str(entry.get("note") or "").split())[:NOTE_MAX]
        out.append({"id": entry["id"], "rest": rest, "note": note, "sets": sets})
    if not out:
        raise ValueError(t("Check off at least one set to finish."))
    return out


# =========================
# Access and lookups
# =========================
def own_workout(client, workout_id):
    workout = get_or_404(Workout, workout_id)
    if workout.client_id != client.id:
        abort(404)
    return workout


def active_workout(client_id):
    return Workout.query.filter_by(client_id=client_id, finished_at=None).order_by(Workout.id.desc()).first()


def default_name():
    hour = to_local(utc_now()).hour
    if hour < 12:
        return t("Morning workout")
    if hour < 17:
        return t("Afternoon workout")
    return t("Evening workout")


def iso_utc(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ") if dt else None


def when_label(dt):
    local = to_local(dt)
    return f"{weekday_name(local.date())[:3]}, {local.day} {month_name(local.month)[:3]} · {local:%H:%M}"


def workout_items_for_page(workout):
    """The running workout's exercises, dropping any the catalog no longer has."""
    items = []
    for item in (workout.draft or {}).get("items") or []:
        if isinstance(item, dict) and exercise_library.get_exercise(item.get("id")):
            items.append(item)
    return items


def finished_exercises(workout):
    """A finished workout's exercises with their sets, for the summary page."""
    sets = WorkoutSet.query.filter_by(workout_id=workout.id).order_by(WorkoutSet.exercise_index, WorkoutSet.position).all()
    by_index = {}
    for s in sets:
        by_index.setdefault(s.exercise_index, []).append(s)
    out = []
    for index, item in enumerate(workout.exercises or []):
        exercise = exercise_library.get_exercise(item.get("id"))
        rows = by_index.get(index, [])
        if not exercise or not rows:
            continue
        number = 0
        lines = []
        for s in rows:
            if s.set_type != "warmup":
                number += 1
            lines.append({"label": str(number) if s.set_type == "normal" else t({"warmup": "W", "drop": "D", "failure": "F"}[s.set_type]),
                          "type": s.set_type, "text": set_line(s.kg, s.reps),
                          "e1rm": fmt_kg(e1rm(s.kg, s.reps)) if e1rm(s.kg, s.reps) else None,
                          "records": [record_label(k) for k in s.records.split(",") if k]})
        out.append({"exercise": exercise, "note": item.get("note") or "", "sets": lines})
    return out


def routine_items_from(workout):
    """A routine's exercises as this workout did them: what "update the routine" saves."""
    by_index = {}
    for s in WorkoutSet.query.filter_by(workout_id=workout.id).order_by(WorkoutSet.exercise_index, WorkoutSet.position):
        by_index.setdefault(s.exercise_index, []).append({"kg": s.kg, "reps": s.reps, "type": s.set_type})
    return [{"id": item["id"], "rest": item.get("rest"), "note": item.get("note") or "", "sets": by_index[index]}
            for index, item in enumerate(workout.exercises or []) if by_index.get(index)]


def routine_to_update(client, workout):
    """The routine this workout came from, if it can be updated and today's sets differ from it."""
    routine = db.session.get(Routine, workout.routine_id) if workout.routine_id else None
    if not routine or routine.client_id != client.id or not can_edit(routine):
        return None
    if routine_items_from(workout) == [
            {"id": i.get("id"), "rest": i.get("rest"), "note": i.get("note") or "",
             "sets": [{"kg": s.get("kg"), "reps": s.get("reps"), "type": s.get("type") or "normal"} for s in i.get("sets") or []]}
            for i in routine.items or []]:
        return None
    return routine


def records_of(workout):
    sets = WorkoutSet.query.filter(WorkoutSet.workout_id == workout.id, WorkoutSet.records != "").order_by(
        WorkoutSet.exercise_index, WorkoutSet.position).all()
    best = {}
    for s in sets:
        metrics = set_metrics(s.kg, s.reps)
        for key in s.records.split(","):
            if key in metrics:
                best[(s.exercise_index, s.exercise_id, key)] = metrics[key]  # later sets beat earlier ones
    out = []
    for (index, exercise_id, key), value in sorted(best.items(), key=lambda kv: (kv[0][0], RECORDS.index(kv[0][2]))):
        exercise = exercise_library.get_exercise(exercise_id)
        if exercise:
            out.append({"exercise": exercise, "label": record_label(key), "value": record_value(key, value)})
    return out


# =========================
# Pages
# =========================
@app.route("/train/<int:client_id>/workouts/start", methods=["POST"])
@login_required
def workout_start(client_id):
    client = library_client(client_id)
    routine = None
    routine_id = request.form.get("routine_id", type=int)
    running = active_workout(client.id)
    if running:
        # Starting the routine that is already running just goes back to it.
        same = routine_id and running.routine_id == routine_id
        return redirect(url_for("workout_page", client_id=client.id, workout_id=running.id,
                                err=None if same else t("This workout is still going. Finish or discard it to start another.")))
    if routine_id:
        routine = own_routine(client, routine_id)
    items = []
    for item in (routine.items if routine else []) or []:
        if exercise_library.get_exercise(item.get("id")):
            items.append({"id": item["id"], "rest": item.get("rest") or 0, "note": item.get("note") or "",
                          "sets": [{"kg": s.get("kg"), "reps": s.get("reps"), "type": s.get("type") or "normal", "done": False}
                                   for s in item.get("sets") or []]})
    now = utc_now()
    workout = Workout(client_id=client.id, routine_id=routine.id if routine else None,
                      started_by_user_id=session.get("user_id"), logged_by=maker(),
                      name=routine.name if routine else default_name(), started_at=now, updated_at=now,
                      draft={"items": items, "saved": 0, "rest": None}, exercises=[])
    db.session.add(workout)
    db.session.commit()
    return redirect(url_for("workout_page", client_id=client.id, workout_id=workout.id))


@app.route("/train/<int:client_id>/workouts/<int:workout_id>")
@login_required
def workout_page(client_id, workout_id):
    client = library_client(client_id)
    workout = own_workout(client, workout_id)
    if workout.finished_at:
        return workout_summary(client, workout)
    items = workout_items_for_page(workout)
    routine = db.session.get(Routine, workout.routine_id) if workout.routine_id else None
    back = (url_for("train_routine", client_id=client.id, routine_id=routine.id)
            if routine and routine.client_id == client.id else url_for("train_library", client_id=client.id))
    return render_template(
        "train/workout.html",
        nav="train",
        no_nav=True,
        client=client,
        workout=workout,
        draft={**(workout.draft or {}), "items": items},
        info=exercise_info(client.id, [i["id"] for i in items]),
        started=iso_utc(workout.started_at),
        picker_rows=picker_rows(),
        muscle_options=[(m, t(m)) for m in exercise_library.MUSCLES],
        equipment_options=[(k, t(v)) for k, v in exercise_library.EQUIPMENT.items()],
        rest_choices=REST_CHOICES,
        back_href=back,
        err=request.args.get("err"),
    )


def workout_summary(client, workout):
    number = Workout.query.filter(Workout.client_id == client.id, Workout.finished_at.isnot(None),
                                  Workout.finished_at <= workout.finished_at).count()
    return render_template(
        "train/workout_done.html",
        nav="train",
        client=client,
        workout=workout,
        number=number,
        just_finished=request.args.get("done") == "1",
        update_routine=routine_to_update(client, workout) if request.args.get("done") == "1" else None,
        when=when_label(workout.started_at),
        duration=duration_label(workout.seconds),
        exercises=finished_exercises(workout),
        records=records_of(workout),
        can_delete=is_admin() or workout.logged_by == "client",
        msg=request.args.get("msg"), err=request.args.get("err"),
    )


@app.route("/train/<int:client_id>/workouts/<int:workout_id>/draft", methods=["POST"])
@login_required
def workout_save_draft(client_id, workout_id):
    client = library_client(client_id)
    workout = own_workout(client, workout_id)
    if workout.finished_at:
        return jsonify({"ok": False, "finished": True}), 409
    try:
        draft = clean_draft((request.get_json(silent=True) or {}).get("draft"))
    except ValueError:
        return jsonify({"ok": False}), 400
    if draft["saved"] >= ((workout.draft or {}).get("saved") or 0):  # an older tab never overwrites a newer save
        workout.draft = draft
        workout.updated_at = utc_now()
        db.session.commit()
    return jsonify({"ok": True})


@app.route("/train/<int:client_id>/workouts/<int:workout_id>/finish", methods=["POST"])
@login_required
def workout_finish(client_id, workout_id):
    client = library_client(client_id)
    workout = own_workout(client, workout_id)
    if workout.finished_at:
        return jsonify({"ok": True, "url": url_for("workout_page", client_id=client.id, workout_id=workout.id)})
    data = request.get_json(silent=True) or {}
    try:
        exercises = clean_log(data.get("items"))
        name = clean_name(data.get("name"), fallback=workout.name)
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    now = utc_now()
    try:
        minutes = int(float(data.get("minutes")))
    except (TypeError, ValueError):
        minutes = None
    seconds = minutes * 60 if minutes else int((now - workout.started_at).total_seconds())
    seconds = max(60, min(MAX_SECONDS, seconds))

    info = exercise_info(client.id, [e["id"] for e in exercises])
    workout.record_count = mark_records(exercises, info)
    for index, item in enumerate(exercises):
        for position, s in enumerate(item["sets"]):
            db.session.add(WorkoutSet(workout_id=workout.id, client_id=client.id, exercise_id=item["id"],
                                      exercise_index=index, position=position, set_type=s["type"], kg=s["kg"],
                                      reps=s["reps"], records=",".join(s["records"]), finished_at=now))
    workout.exercises = [{"id": e["id"], "note": e["note"], "rest": e["rest"]} for e in exercises]
    workout.name = name
    workout.note = " ".join(str(data.get("note") or "").split())[:NOTE_MAX]
    workout.seconds = seconds
    workout.finished_at = now
    workout.volume = round(sum((s["kg"] or 0) * s["reps"] for e in exercises for s in e["sets"]), 1)
    workout.set_count = sum(len(e["sets"]) for e in exercises)
    workout.draft = None
    workout.updated_at = now
    db.session.commit()
    return jsonify({"ok": True, "url": url_for("workout_page", client_id=client.id, workout_id=workout.id, done=1)})


@app.route("/train/<int:client_id>/workouts/<int:workout_id>/update-routine", methods=["POST"])
@login_required
def workout_update_routine(client_id, workout_id):
    client = library_client(client_id)
    workout = own_workout(client, workout_id)
    routine = own_routine(client, workout.routine_id or 0) if workout.finished_at else abort(400)
    if not can_edit(routine):
        abort(403)
    routine.items = routine_items_from(workout)
    routine.updated_at = utc_now()
    db.session.commit()
    return redirect(url_for("workout_page", client_id=client.id, workout_id=workout.id,
                            msg=t("{name} updated. Next time starts from today's sets.", name=routine.name)))


@app.route("/train/<int:client_id>/workouts/<int:workout_id>/discard", methods=["POST"])
@login_required
def workout_discard(client_id, workout_id):
    client = library_client(client_id)
    workout = own_workout(client, workout_id)
    if workout.finished_at:
        abort(400)
    db.session.delete(workout)
    db.session.commit()
    return redirect(url_for("train_library", client_id=client.id, msg=t("Workout discarded.")))


@app.route("/train/<int:client_id>/workouts/<int:workout_id>/delete", methods=["POST"])
@login_required
def workout_delete(client_id, workout_id):
    client = library_client(client_id)
    workout = own_workout(client, workout_id)
    if not workout.finished_at or not (is_admin() or workout.logged_by == "client"):
        abort(403)
    WorkoutSet.query.filter_by(workout_id=workout.id).delete(synchronize_session=False)
    db.session.delete(workout)
    db.session.commit()
    return redirect(url_for("train_history", client_id=client.id, msg=t("Workout deleted.")))


@app.route("/train/<int:client_id>/exercise-info")
@login_required
def workout_exercise_info(client_id):
    client = library_client(client_id)
    ids = [i for i in (request.args.get("ids") or "").split(",") if exercise_library.get_exercise(i)][:MAX_EXERCISES]
    return jsonify({"ok": True, "info": exercise_info(client.id, ids)})


@app.route("/train/<int:client_id>/history")
@login_required
def train_history(client_id):
    client = library_client(client_id)
    page = max(1, request.args.get("page", type=int) or 1)
    query = Workout.query.filter(Workout.client_id == client.id, Workout.finished_at.isnot(None)).order_by(
        Workout.finished_at.desc())
    rows = query.offset((page - 1) * HISTORY_PAGE).limit(HISTORY_PAGE + 1).all()
    more = len(rows) > HISTORY_PAGE
    rows = rows[:HISTORY_PAGE]
    counts = {}
    if rows:
        for wid, index, n in (db.session.query(WorkoutSet.workout_id, WorkoutSet.exercise_index, db.func.count())
                              .filter(WorkoutSet.workout_id.in_([w.id for w in rows]))
                              .group_by(WorkoutSet.workout_id, WorkoutSet.exercise_index)):
            counts[(wid, index)] = n
    workouts = []
    for w in rows:
        lines = []
        for index, item in enumerate(w.exercises or []):
            exercise = exercise_library.get_exercise(item.get("id"))
            if exercise:
                lines.append({"text": f"{counts.get((w.id, index), 0)} × {exercise['name']}",
                              "id": exercise["id"], "equipment": exercise["equipment"]})
        workouts.append({"w": w, "when": when_label(w.started_at), "duration": duration_label(w.seconds),
                         "lines": lines[:4], "more": max(0, len(lines) - 4)})
    return render_template(
        "train/history.html",
        nav="train",
        client=client,
        title_text=library_title(client),
        coach_viewing_client=is_admin() and not is_personal(client),
        workouts=workouts,
        page=page,
        more=more,
        active=active_workout(client.id),
        msg=request.args.get("msg"), err=request.args.get("err"),
    )


# =========================
# One exercise's history, progress and records (the tabs on the exercise page)
# =========================
MEDALS = ("gold", "silver", "bronze")


def exercise_client():
    """Whose numbers the exercise page shows: ?client= (the coach, or that client), else the viewer's own."""
    client_id = request.args.get("client", type=int)
    if client_id:
        return library_client(client_id)
    if is_admin():
        return personal_client_for(current_user())
    own = current_client_id()
    return db.session.get(Client, own) if own else None


def short_when(dt):
    local = to_local(dt)
    return f"{local.day} {month_name(local.month)[:3]} {local.year}"


def exercise_tabs(exercise_id):
    client = exercise_client()
    stats = {"client": client, "sessions": [], "records": [], "series": [], "metrics": [], "totals": None}
    if not client:
        return {"stats": stats}
    rows = (db.session.query(WorkoutSet, Workout).join(Workout, Workout.id == WorkoutSet.workout_id)
            .filter(WorkoutSet.client_id == client.id, WorkoutSet.exercise_id == exercise_id,
                    Workout.finished_at.isnot(None))
            .order_by(WorkoutSet.finished_at, WorkoutSet.workout_id, WorkoutSet.exercise_index, WorkoutSet.position).all())
    if not rows:
        return {"stats": stats}

    def workout_url(w):
        return url_for("workout_page", client_id=client.id, workout_id=w.id)

    # Records: the three best workouts for each kind, by their best set (ties go to whoever got
    # there first), so one session can't take two medals of the same kind.
    candidates = {k: {} for k in RECORDS}
    for s, w in rows:
        if s.set_type != "warmup":
            for key, value in set_metrics(s.kg, s.reps).items():
                held = candidates[key].get(w.id)
                if not held or value > held[0]:
                    candidates[key][w.id] = (value, s, w)
    best_rank = {}
    for key in RECORDS:
        top = sorted(candidates[key].values(), key=lambda c: (-c[0], c[1].finished_at, c[1].id))[:3]
        if not top:
            continue
        entries = []
        for rank, (value, s, w) in enumerate(top):
            best_rank[s.id] = min(best_rank.get(s.id, 9), rank)
            entries.append({"medal": MEDALS[rank], "value": record_value(key, value), "set": set_line(s.kg, s.reps),
                            "when": short_when(w.started_at), "url": workout_url(w)})
        stats["records"].append({"label": record_label(key), "entries": entries})

    # History, newest first; progress, oldest first.
    sessions = {}
    order = []
    for s, w in rows:
        if w.id not in sessions:
            sessions[w.id] = {"w": w, "sets": [], "number": 0}
            order.append(w.id)
        entry = sessions[w.id]
        if s.set_type != "warmup":
            entry["number"] += 1
        label = str(entry["number"]) if s.set_type == "normal" else t({"warmup": "W", "drop": "D", "failure": "F"}[s.set_type])
        rank = best_rank.get(s.id)
        entry["sets"].append({"label": label, "type": s.set_type, "text": set_line(s.kg, s.reps), "s": s,
                              "e1rm": fmt_kg(e1rm(s.kg, s.reps)) if e1rm(s.kg, s.reps) else None,
                              "medal": MEDALS[rank] if rank is not None else None})
    weighted = any(s.kg for s, _ in rows)
    for wid in order:
        entry = sessions[wid]
        work = [x["s"] for x in entry["sets"] if x["type"] != "warmup"] or [x["s"] for x in entry["sets"]]
        point = {"t": iso_utc(entry["w"].started_at), "label": short_when(entry["w"].started_at), "name": entry["w"].name}
        if weighted:
            point["e1rm"] = max((e1rm(s.kg, s.reps) or 0) for s in work)
            point["weight"] = max((s.kg or 0) for s in work)
            point["volume"] = round(sum((s.kg or 0) * s.reps for s in work), 1)
        else:
            point["reps"] = max(s.reps for s in work)
            point["total"] = sum(s.reps for s in work)
        stats["series"].append(point)
    stats["metrics"] = ([("e1rm", t("Best 1RM"), "kg"), ("weight", t("Heaviest weight"), "kg"), ("volume", t("Volume"), "kg")]
                        if weighted else [("reps", t("Most reps"), ""), ("total", t("Total reps"), "")])
    stats["sessions"] = [{"w": sessions[wid]["w"], "when": when_label(sessions[wid]["w"].started_at),
                          "url": workout_url(sessions[wid]["w"]), "sets": sessions[wid]["sets"]}
                         for wid in reversed(order[-30:])]
    stats["totals"] = {"workouts": len(order), "sets": len(rows), "reps": sum(s.reps for s, _ in rows),
                       "volume": round(sum((s.kg or 0) * s.reps for s, _ in rows))}
    return {"stats": stats}


@app.context_processor
def inject_live_workout():
    """The 'workout in progress' bar shown above the menu on every other page."""
    uid = session.get("user_id")
    if not uid:
        return {}
    workout = (Workout.query.with_entities(Workout.id, Workout.client_id, Workout.name, Workout.started_at)
               .filter(Workout.started_by_user_id == uid, Workout.finished_at.is_(None))
               .order_by(Workout.id.desc()).first())
    if not workout or workout.started_at < utc_now() - timedelta(days=2):
        return {}
    return {"live_workout": {"url": url_for("workout_page", client_id=workout.client_id, workout_id=workout.id),
                             "name": workout.name, "started": iso_utc(workout.started_at)}}


app.jinja_env.globals.update(record_label=record_label)
