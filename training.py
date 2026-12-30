"""Training library: programs and routines (Lyfta-style), built on the TalkToFit exercises.

Every library belongs to a Client record: a client's own, or the coach's personal record for
the coach's own training. A program groups routines; a routine is a template: its exercises,
in order, each with a rest time, a note and planned sets (kg x reps, and a set type). The
template is kept as JSON on the routine because it is only ever read and saved whole; the
workouts logged from it (next step) get their own tables, since history and records query them.

Who may change what: the coach can change everything. A client can make their own programs
and routines and change those; what the coach made for them they can use but not edit.

Imported at the end of app.py, so everything it takes from app already exists.
"""

import re

from flask import abort, jsonify, redirect, render_template, request, url_for

import exercise_library
from app import (
    Client, app, coached_clients, current_client_id, current_user, db, get_or_404, is_admin,
    login_required, personal_client_for, t, utc_now,
)

SET_TYPES = ("normal", "warmup", "drop", "failure")
REST_CHOICES = (0, 30, 45, 60, 90, 120, 150, 180, 240, 300)
MAX_EXERCISES = 40
MAX_SETS = 30
NAME_MAX = 80
NOTE_MAX = 300
# Planning guess for a set with no rest time set: about a minute of work plus two of rest.
DEFAULT_SET_SECONDS = 180
WORK_SECONDS = 60

# Muted tile colours for routines, in the khaki palette (Lyfta gives each routine a colour).
TILE_COLORS = ("#7D8F5A", "#B07A4A", "#5F7E99", "#A4884A", "#8A6A8C", "#5E8A7E", "#B0624E", "#6E6A4A")


# =========================
# Models
# =========================
class TrainingProgram(db.Model):
    __tablename__ = "training_program"
    id = db.Column(db.Integer, primary_key=True)
    client_id = db.Column(db.Integer, db.ForeignKey("client.id"), nullable=False, index=True)
    name = db.Column(db.String(NAME_MAX), nullable=False)
    created_by = db.Column(db.String(10), nullable=False, default="client")  # "coach" or "client"
    created_at = db.Column(db.DateTime, nullable=False, default=utc_now)
    updated_at = db.Column(db.DateTime, nullable=False, default=utc_now)


class Routine(db.Model):
    __tablename__ = "routine"
    id = db.Column(db.Integer, primary_key=True)
    client_id = db.Column(db.Integer, db.ForeignKey("client.id"), nullable=False, index=True)
    program_id = db.Column(db.Integer, db.ForeignKey("training_program.id"), nullable=True, index=True)
    name = db.Column(db.String(NAME_MAX), nullable=False)
    # [{"id": exercise id, "rest": seconds or null, "note": "", "sets": [{"kg", "reps", "type"}]}]
    items = db.Column(db.JSON, nullable=False, default=list)
    position = db.Column(db.Integer, nullable=False, default=0)
    created_by = db.Column(db.String(10), nullable=False, default="client")
    created_at = db.Column(db.DateTime, nullable=False, default=utc_now)
    updated_at = db.Column(db.DateTime, nullable=False, default=utc_now)


def delete_client_training(client_id):
    """Called by delete_client_data before the client row goes."""
    from workouts import delete_client_workouts  # workouts.py imports this module
    delete_client_workouts(client_id)
    Routine.query.filter_by(client_id=client_id).delete(synchronize_session=False)
    TrainingProgram.query.filter_by(client_id=client_id).delete(synchronize_session=False)


# =========================
# Access
# =========================
def library_client(client_id):
    client = get_or_404(Client, client_id)
    if is_admin() or current_client_id() == client_id:
        return client
    abort(403)


def maker():
    return "coach" if is_admin() else "client"


def can_edit(item):
    return is_admin() or item.created_by == "client"


def require_edit(item):
    if not can_edit(item):
        abort(403)


def own_program(client, program_id):
    program = get_or_404(TrainingProgram, program_id)
    if program.client_id != client.id:
        abort(404)
    return program


def own_routine(client, routine_id):
    routine = get_or_404(Routine, routine_id)
    if routine.client_id != client.id:
        abort(404)
    return routine


def is_personal(client):
    return client.owner_user_id is not None


def library_title(client):
    if not is_admin() or is_personal(client):
        return t("Your library")
    return t("{name}'s library", name=client.name.split()[0] if client.name else "")


# =========================
# Routine content
# =========================
def initials(name):
    words = [w for w in (name or "").split() if w[:1].isalnum()] or ["?"]
    return (words[0][:1] + (words[1][:1] if len(words) > 1 else "")) or "?"


def tile_color(item_id):
    return TILE_COLORS[(item_id or 0) % len(TILE_COLORS)]


def fmt_kg(value):
    return f"{value:g}"


def _range(values, unit):
    values = sorted(v for v in values if v is not None)
    if not values:
        return None
    low, high = fmt_kg(values[0]), fmt_kg(values[-1])
    return f"{low} {unit}" if low == high else f"{low} - {high} {unit}"


def exercise_line(item):
    """'2 sets • 7 - 8 reps • 15 - 20 kg', like a routine row in Lyfta."""
    sets = item.get("sets") or []
    parts = [t("1 set") if len(sets) == 1 else t("{n} sets", n=len(sets))]
    reps = _range([s.get("reps") for s in sets], t("reps"))
    kg = _range([s.get("kg") for s in sets], "kg")
    parts += [p for p in (reps, kg) if p]
    return " • ".join(parts)


def routine_items(routine):
    """The routine's exercises with their catalog entries, skipping any the catalog dropped."""
    out = []
    for item in routine.items or []:
        exercise = exercise_library.get_exercise(item.get("id"))
        if exercise:
            out.append({**item, "exercise": exercise, "line": exercise_line(item),
                        "equipment_label": t(exercise_library.EQUIPMENT[exercise["equipment"]])})
    return out


def routine_stats(items):
    total_sets = sum(len(i.get("sets") or []) for i in items)
    seconds = 0
    for i in items:
        per_set = (i["rest"] + WORK_SECONDS) if i.get("rest") else DEFAULT_SET_SECONDS
        seconds += per_set * len(i.get("sets") or [])
    minutes = max(5, round(seconds / 60 / 5) * 5) if total_sets else 0
    worked = {m for i in items for m in i["exercise"]["primary"]}
    muscles = [t(m) for m in exercise_library.MUSCLES if m in worked]
    return {"sets": total_sets, "minutes": minutes, "exercises": len(items), "muscles": muscles}


def _number(value, cast, low, high):
    if value in (None, ""):
        return None
    try:
        number = cast(float(str(value).replace(",", ".")))
    except (TypeError, ValueError):
        raise ValueError("number")
    if not (low <= number <= high):
        raise ValueError("range")
    return round(number, 2) if cast is float else number


def clean_items(raw):
    """Validate the editor's exercises; raises ValueError with a message for the user."""
    if not isinstance(raw, list) or not raw:
        raise ValueError(t("Add at least one exercise."))
    if len(raw) > MAX_EXERCISES:
        raise ValueError(t("A routine can have up to {n} exercises.", n=MAX_EXERCISES))
    items = []
    for entry in raw:
        if not isinstance(entry, dict) or not exercise_library.get_exercise(entry.get("id")):
            raise ValueError(t("One of the exercises isn't in the library any more."))
        sets_raw = entry.get("sets") or []
        if not isinstance(sets_raw, list) or not sets_raw:
            raise ValueError(t("Every exercise needs at least one set."))
        if len(sets_raw) > MAX_SETS:
            raise ValueError(t("An exercise can have up to {n} sets.", n=MAX_SETS))
        sets = []
        for s in sets_raw:
            s = s if isinstance(s, dict) else {}
            try:
                kg = _number(s.get("kg"), float, 0, 1000)
                reps = _number(s.get("reps"), int, 0, 1000)
            except ValueError:
                raise ValueError(t("Check the kg and reps: use numbers from 0 to 1000."))
            set_type = s.get("type") if s.get("type") in SET_TYPES else "normal"
            sets.append({"kg": kg, "reps": reps, "type": set_type})
        rest = entry.get("rest")
        rest = int(rest) if str(rest).isdigit() and int(rest) in REST_CHOICES and int(rest) > 0 else None
        note = re.sub(r"\s+", " ", str(entry.get("note") or "")).strip()[:NOTE_MAX]
        items.append({"id": entry["id"], "rest": rest, "note": note, "sets": sets})
    return items


def clean_name(value, fallback=None):
    name = re.sub(r"\s+", " ", str(value or "")).strip()[:NAME_MAX]
    if not name and fallback is None:
        raise ValueError(t("Give it a name."))
    return name or fallback


def copy_targets(exclude_id):
    """Libraries the coach can copy into: their own and every active client's."""
    me = personal_client_for(current_user(), create=True)
    clients = coached_clients().filter(Client.is_active.is_(True)).order_by(Client.name).all()
    targets = [(me.id, t("My library"))] + [(c.id, c.name) for c in clients]
    return [(cid, label) for cid, label in targets if cid != exclude_id]


def next_position(program_id):
    if not program_id:
        return 0
    last = db.session.query(db.func.max(Routine.position)).filter(Routine.program_id == program_id).scalar()
    return (last or 0) + 1


def active_workout(client_id):
    from workouts import active_workout as running  # workouts.py imports this module
    return running(client_id)


def picker_rows():
    """The exercise list the routine editor searches: id, name, equipment, primary muscles, all muscles."""
    return [[e["id"], e["name"], e["equipment"], e["primary"], [m["name"] for m in e["muscles"]]]
            for e in exercise_library.all_exercises()]


# =========================
# Pages
# =========================
@app.route("/train")
@login_required
def train_home():
    if is_admin():
        client = personal_client_for(current_user(), create=True)
    else:
        client = get_or_404(Client, current_client_id())
    if request.args.get("view") == "history":
        return redirect(url_for("train_history", client_id=client.id))
    return redirect(url_for("train_library", client_id=client.id, **request.args))


@app.route("/train/<int:client_id>")
@login_required
def train_library(client_id):
    client = library_client(client_id)
    view = request.args.get("view") if request.args.get("view") in ("programs", "routines") else "programs"
    programs = TrainingProgram.query.filter_by(client_id=client.id).order_by(TrainingProgram.updated_at.desc()).all()
    routines = Routine.query.filter_by(client_id=client.id).order_by(Routine.updated_at.desc()).all()
    counts = {}
    for r in routines:
        counts[r.program_id] = counts.get(r.program_id, 0) + 1
    names = {p.id: p.name for p in programs}
    return render_template(
        "train/library.html",
        nav="train",
        client=client,
        view=view,
        title_text=library_title(client),
        coach_viewing_client=is_admin() and not is_personal(client),
        programs=[{"p": p, "count": counts.get(p.id, 0), "editable": can_edit(p)} for p in programs],
        routines=[{"r": r, "count": len(r.items or []), "program": names.get(r.program_id),
                   "initials": initials(r.name), "color": tile_color(r.id), "editable": can_edit(r)} for r in routines],
        active=active_workout(client.id),
        msg=request.args.get("msg"), err=request.args.get("err"),
    )


@app.route("/train/<int:client_id>/programs", methods=["POST"])
@login_required
def train_program_create(client_id):
    client = library_client(client_id)
    try:
        name = clean_name(request.form.get("name"))
    except ValueError as exc:
        return redirect(url_for("train_library", client_id=client.id, err=str(exc)))
    program = TrainingProgram(client_id=client.id, name=name, created_by=maker())
    db.session.add(program)
    db.session.commit()
    return redirect(url_for("train_program", client_id=client.id, program_id=program.id))


@app.route("/train/<int:client_id>/programs/<int:program_id>")
@login_required
def train_program(client_id, program_id):
    client = library_client(client_id)
    program = own_program(client, program_id)
    routines = Routine.query.filter_by(program_id=program.id).order_by(Routine.position, Routine.id).all()
    return render_template(
        "train/program.html",
        nav="train",
        client=client,
        program=program,
        editable=can_edit(program),
        routines=[{"r": r, "count": len(r.items or []), "initials": initials(r.name), "color": tile_color(r.id),
                   "editable": can_edit(r)} for r in routines],
        copy_targets=copy_targets(client.id) if is_admin() else [],
        msg=request.args.get("msg"), err=request.args.get("err"),
    )


@app.route("/train/<int:client_id>/programs/<int:program_id>/rename", methods=["POST"])
@login_required
def train_program_rename(client_id, program_id):
    client = library_client(client_id)
    program = own_program(client, program_id)
    require_edit(program)
    try:
        program.name = clean_name(request.form.get("name"))
    except ValueError as exc:
        return redirect(url_for("train_program", client_id=client.id, program_id=program.id, err=str(exc)))
    program.updated_at = utc_now()
    db.session.commit()
    return redirect(url_for("train_program", client_id=client.id, program_id=program.id))


@app.route("/train/<int:client_id>/programs/<int:program_id>/delete", methods=["POST"])
@login_required
def train_program_delete(client_id, program_id):
    client = library_client(client_id)
    program = own_program(client, program_id)
    require_edit(program)
    routines = Routine.query.filter_by(program_id=program.id).all()
    if any(not can_edit(r) for r in routines):
        abort(403)
    for r in routines:
        db.session.delete(r)
    db.session.delete(program)
    db.session.commit()
    return redirect(url_for("train_library", client_id=client.id, msg=t("Program deleted.")))


@app.route("/train/<int:client_id>/programs/<int:program_id>/copy", methods=["POST"])
@login_required
def train_program_copy(client_id, program_id):
    if not is_admin():
        abort(403)
    client = library_client(client_id)
    program = own_program(client, program_id)
    target = get_or_404(Client, request.form.get("target_id", type=int) or 0)
    copy = TrainingProgram(client_id=target.id, name=program.name, created_by="coach")
    db.session.add(copy)
    db.session.flush()
    for r in Routine.query.filter_by(program_id=program.id).order_by(Routine.position, Routine.id):
        db.session.add(Routine(client_id=target.id, program_id=copy.id, name=r.name, items=list(r.items or []),
                               position=r.position, created_by="coach"))
    db.session.commit()
    return redirect(url_for("train_program", client_id=client.id, program_id=program.id,
                            msg=t("Copied to {name}.", name=target.name)))


@app.route("/train/<int:client_id>/routines/<int:routine_id>")
@login_required
def train_routine(client_id, routine_id):
    client = library_client(client_id)
    routine = own_routine(client, routine_id)
    items = routine_items(routine)
    program = db.session.get(TrainingProgram, routine.program_id) if routine.program_id else None
    programs = TrainingProgram.query.filter_by(client_id=client.id).order_by(TrainingProgram.name).all()
    return render_template(
        "train/routine.html",
        nav="train",
        client=client,
        routine=routine,
        program=program,
        items=items,
        stats=routine_stats(items),
        editable=can_edit(routine),
        programs=[p for p in programs if can_edit(p)],
        copy_targets=copy_targets(client.id) if is_admin() else [],
        back_href=url_for("train_program", client_id=client.id, program_id=program.id) if program
        else url_for("train_library", client_id=client.id, view="routines"),
        msg=request.args.get("msg"), err=request.args.get("err"),
    )


def _editor(client, routine=None, program=None):
    items = routine.items if routine else []
    programs = [p for p in TrainingProgram.query.filter_by(client_id=client.id).order_by(TrainingProgram.name) if can_edit(p)]
    if routine:
        back = url_for("train_routine", client_id=client.id, routine_id=routine.id)
    elif program:
        back = url_for("train_program", client_id=client.id, program_id=program.id)
    else:
        back = url_for("train_library", client_id=client.id, view="routines")
    return render_template(
        "train/routine_edit.html",
        nav="train",
        no_nav=True,
        client=client,
        routine=routine,
        program_id=(routine.program_id if routine else (program.id if program else None)),
        programs=programs,
        items=items,
        picker_rows=picker_rows(),
        muscle_options=[(m, t(m)) for m in exercise_library.MUSCLES],
        equipment_options=[(k, t(v)) for k, v in exercise_library.EQUIPMENT.items()],
        rest_choices=REST_CHOICES,
        back_href=back,
    )


@app.route("/train/<int:client_id>/routines/new")
@login_required
def train_routine_new(client_id):
    client = library_client(client_id)
    program_id = request.args.get("program", type=int)
    program = own_program(client, program_id) if program_id else None
    if program:
        require_edit(program)
    return _editor(client, program=program)


@app.route("/train/<int:client_id>/routines/<int:routine_id>/edit")
@login_required
def train_routine_edit(client_id, routine_id):
    client = library_client(client_id)
    routine = own_routine(client, routine_id)
    require_edit(routine)
    return _editor(client, routine=routine)


@app.route("/train/<int:client_id>/routines/save", methods=["POST"])
@login_required
def train_routine_save(client_id):
    client = library_client(client_id)
    data = request.get_json(silent=True) or {}
    routine = None
    if data.get("routine_id"):
        routine = own_routine(client, int(data["routine_id"]))
        require_edit(routine)
    program_id = data.get("program_id") or None
    if program_id:
        program = own_program(client, int(program_id))
        require_edit(program)
        program_id = program.id
    try:
        name = clean_name(data.get("name"))
        items = clean_items(data.get("items"))
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    now = utc_now()
    if routine is None:
        routine = Routine(client_id=client.id, created_by=maker(), position=next_position(program_id), created_at=now)
        db.session.add(routine)
    elif routine.program_id != program_id:
        routine.position = next_position(program_id)
    routine.name = name
    routine.items = items
    routine.program_id = program_id
    routine.updated_at = now
    if program_id:
        db.session.get(TrainingProgram, program_id).updated_at = now
    db.session.commit()
    return jsonify({"ok": True, "url": url_for("train_routine", client_id=client.id, routine_id=routine.id)})


@app.route("/train/<int:client_id>/routines/<int:routine_id>/delete", methods=["POST"])
@login_required
def train_routine_delete(client_id, routine_id):
    client = library_client(client_id)
    routine = own_routine(client, routine_id)
    require_edit(routine)
    program_id = routine.program_id
    db.session.delete(routine)
    db.session.commit()
    if program_id and request.form.get("back") != "routines":
        return redirect(url_for("train_program", client_id=client.id, program_id=program_id, msg=t("Routine deleted.")))
    return redirect(url_for("train_library", client_id=client.id, view="routines", msg=t("Routine deleted.")))


@app.route("/train/<int:client_id>/routines/<int:routine_id>/duplicate", methods=["POST"])
@login_required
def train_routine_duplicate(client_id, routine_id):
    client = library_client(client_id)
    routine = own_routine(client, routine_id)
    copy = Routine(client_id=client.id, program_id=routine.program_id,
                   name=t("{name} copy", name=routine.name)[:NAME_MAX], items=list(routine.items or []),
                   position=next_position(routine.program_id), created_by=maker())
    db.session.add(copy)
    db.session.commit()
    return redirect(url_for("train_routine", client_id=client.id, routine_id=copy.id, msg=t("Routine duplicated.")))


@app.route("/train/<int:client_id>/routines/<int:routine_id>/move", methods=["POST"])
@login_required
def train_routine_move(client_id, routine_id):
    client = library_client(client_id)
    routine = own_routine(client, routine_id)
    require_edit(routine)
    program_id = request.form.get("program_id", type=int)
    if program_id:
        program = own_program(client, program_id)
        require_edit(program)
        program.updated_at = utc_now()
    if routine.program_id != program_id:
        routine.program_id = program_id
        routine.position = next_position(program_id)
        routine.updated_at = utc_now()
    db.session.commit()
    return redirect(url_for("train_routine", client_id=client.id, routine_id=routine.id))


@app.route("/train/<int:client_id>/routines/<int:routine_id>/copy", methods=["POST"])
@login_required
def train_routine_copy(client_id, routine_id):
    if not is_admin():
        abort(403)
    client = library_client(client_id)
    routine = own_routine(client, routine_id)
    target = get_or_404(Client, request.form.get("target_id", type=int) or 0)
    db.session.add(Routine(client_id=target.id, name=routine.name, items=list(routine.items or []), created_by="coach"))
    db.session.commit()
    return redirect(url_for("train_routine", client_id=client.id, routine_id=routine.id,
                            msg=t("Copied to {name}.", name=target.name)))


app.jinja_env.globals.update(rest_label=lambda s: t("Off") if not s else (f"{s // 60}:{s % 60:02d}" if s >= 60 else f"{s}s"))
