"""Training stats: totals for a time range, sets per muscle (the front/back muscle map),
workouts or volume per week or month, the week streak, and milestone medals for the weight
lifted and the number of workouts.

Imported at the end of app.py, after workouts.py.
"""
from collections import defaultdict
from datetime import date, datetime, time, timedelta, timezone

from flask import render_template, request

import exercise_library
from app import APP_TZ, app, db, is_admin, local_today, login_required, month_name, t, to_local, weekday_name
from training import is_personal, library_client, library_title
from workouts import Workout, WorkoutSet, active_workout, duration_label

RANGES = (("7", 7, "7 days"), ("30", 30, "30 days"), ("90", 90, "3 months"), ("365", 365, "1 year"), ("all", None, "All time"))
# Total weight lifted, in kg, and finished workouts.
VOLUME_MEDALS = (1_000, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 500_000, 1_000_000, 2_500_000, 5_000_000, 10_000_000)
WORKOUT_MEDALS = (1, 10, 25, 50, 100, 250, 500, 1000)


# =========================
# The muscle map
# =========================
# The right half of the figure (x >= 80) in a 160 x 360 box; the left half is its mirror image.
# Every catalog muscle has a shape on the front, the back, or both.
BODY = (
    "M80 6 C92 6 99 15 99 28 C99 40 94 47 89 50 L90 56 C97 59 106 60 113 63 C122 66 126 74 127 86 "
    "L130 120 C133 140 136 156 137 176 C138 184 134 188 131 186 L127 176 C123 160 119 145 117 130 "
    "L113 104 L111 118 C110 134 111 150 113 166 C116 190 115 214 112 240 C111 252 111 262 110 270 "
    "C112 290 111 312 107 330 L108 344 C109 350 104 352 99 351 L95 349 C94 338 95 330 94 318 "
    "C92 300 91 284 92 270 C91 254 88 236 86 214 L80 182 Z"
)
FOREARM = "M118 136 C123 134 127 138 129 146 C132 158 134 168 135 178 L130 180 C126 168 121 156 118 146 Z"
SIDE_DELT = "M110 64 C119 65 124 71 125 82 C125 90 122 96 119 100 C118 90 117 78 112 70 Z"
FRONT = {
    "Neck": "M80 50 L88 51 L90 58 L84 62 L80 62 Z",
    "Traps": "M89 57 C96 60 104 61 108 63 L96 66 L90 62 Z",
    "Front Delts": "M100 66 C108 64 114 66 116 72 C117 80 114 88 109 94 C106 86 102 76 96 70 Z",
    "Side Delts": SIDE_DELT,
    "Chest": "M82 68 L95 68 C102 74 107 84 108 96 C104 103 95 106 86 105 L82 103 Z",
    "Biceps": "M110 98 C114 92 120 96 122 104 C124 114 124 124 122 132 C118 132 114 126 112 118 Z",
    "Forearms": FOREARM,
    "Core": "M81 108 L92 108 C94 124 95 142 94 160 C90 168 85 172 81 172 Z",
    "Obliques": "M95 110 L106 106 C109 118 110 134 108 150 L104 162 C99 158 96 150 96 140 Z",
    "Hip Flexors": "M95 164 L104 166 C104 176 100 184 94 190 L88 180 Z",
    "Abductors": "M106 156 C110 162 112 172 112 184 L108 196 C106 186 105 176 104 166 Z",
    "Quads": "M95 192 C101 184 107 186 111 196 C114 214 113 234 110 254 C108 262 104 266 100 266 "
             "C95 262 92 252 91 240 C90 224 91 206 95 192 Z",
    "Adductors": "M82 184 L88 184 C93 194 92 210 90 226 C88 214 85 200 82 192 Z",
    "Tibialis": "M96 278 C99 276 102 280 102 290 C102 304 101 316 99 326 C97 316 95 302 95 290 Z",
    "Calves": "M103 276 C108 280 110 290 109 302 C108 312 106 320 104 326 C103 312 103 296 103 276 Z",
}
BACK = {
    "Neck": "M80 48 L87 50 L88 56 L80 58 Z",
    "Traps": "M80 54 L89 55 C96 59 104 61 110 64 L99 70 C94 80 90 96 86 112 L80 124 Z",
    "Rear Delts": "M100 66 C108 63 114 66 116 73 C116 80 113 87 109 92 C106 84 103 76 98 71 Z",
    "Side Delts": SIDE_DELT,
    "Upper Back": "M98 72 C103 78 106 86 107 96 L96 112 L88 112 C91 98 94 84 98 72 Z",
    "Lats": "M107 98 C110 108 110 122 107 138 C103 148 97 154 92 156 L88 146 L88 116 L97 114 Z",
    "Lower Back": "M81 128 L87 120 L88 148 L92 160 L86 168 L81 168 Z",
    "Triceps": "M111 96 C116 92 122 96 123 106 C124 116 123 126 121 132 C117 130 113 124 111 114 Z",
    "Forearms": FOREARM,
    "Abductors": "M98 160 C104 158 109 160 111 166 L111 176 C106 172 101 170 96 170 Z",
    "Glutes": "M81 172 C88 168 98 170 106 176 C112 184 113 196 110 206 C103 212 92 212 84 208 L81 204 Z",
    "Hamstrings": "M88 214 C96 214 104 212 110 210 C112 226 111 244 107 262 L100 266 C96 256 94 244 92 232 Z",
    "Adductors": "M82 212 L87 214 C90 226 90 238 89 246 C86 236 83 224 82 216 Z",
    "Calves": "M94 274 C98 270 106 272 109 282 C111 294 109 306 105 316 L100 320 C96 312 94 298 94 286 Z",
}

# One hue, light to dark (magnitude), from the tile colour to the app's muscle orange.
_HEAT = ((0xEC, 0xDC, 0xBA), (0xD4, 0x89, 0x2A), (0x8F, 0x47, 0x14))
NO_SETS = "#E6DDC8"


def heat_color(level):
    if level <= 0:
        return NO_SETS
    level = min(1.0, level)
    a, b = (_HEAT[0], _HEAT[1]) if level < 0.5 else (_HEAT[1], _HEAT[2])
    f = level / 0.5 if level < 0.5 else (level - 0.5) / 0.5
    return "#%02X%02X%02X" % tuple(round(a[i] + (b[i] - a[i]) * f) for i in range(3))


def sets_label(n):
    n = round(n, 1)
    shown = int(n) if n == int(n) else n
    return t("1 set") if shown == 1 else t("{n} sets", n=shown)


def muscle_map(sets):
    """What the muscle_map macro draws, from sets per muscle (fractional: a helper muscle counts
    part of a set)."""
    top = max(sets.values(), default=0)
    views = []
    for key, label, shapes in (("front", t("Front view"), FRONT), ("back", t("Back view"), BACK)):
        views.append({"key": key, "label": label, "body": BODY, "shapes": [
            {"muscle": m, "label": t(m), "d": d, "on": bool(sets.get(m)), "fill": heat_color(sets.get(m, 0) / top if top else 0),
             "sets": sets_label(sets.get(m, 0)) if sets.get(m) else t("No sets")}
            for m, d in shapes.items()]})
    return {"views": views, "any": top > 0, "low": heat_color(0.15), "mid": heat_color(0.5), "high": heat_color(1)}


def sets_per_muscle(sets_rows):
    """(exercise_id, set_type) rows -> {muscle: sets}. Warm-ups don't count; a helper muscle gets
    its share of the set (the catalog's 0-1 share), as Lyfta and Hevy do."""
    out = defaultdict(float)
    for exercise_id, set_type in sets_rows:
        if set_type == "warmup":
            continue
        exercise = exercise_library.get_exercise(exercise_id)
        for m in (exercise or {}).get("muscles", []):
            out[m["name"]] += m["share"]
    return dict(out)


def routine_muscle_map(routine):
    rows = []
    for item in routine.items or []:
        for s in item.get("sets") or []:
            rows.append((item.get("id"), s.get("type") or "normal"))
    return muscle_map(sets_per_muscle(rows))


def workout_muscle_map(workout):
    rows = db.session.query(WorkoutSet.exercise_id, WorkoutSet.set_type).filter(WorkoutSet.workout_id == workout.id).all()
    return muscle_map(sets_per_muscle(rows))


app.jinja_env.globals["heat_color"] = heat_color


# =========================
# Medals
# =========================
def tonnes(kg):
    value = kg / 1000
    return f"{value:,.0f} t" if value >= 10 or value == int(value) else f"{value:,.1f} t"


def _tier(i, count):
    # The first third bronze, then silver, then gold.
    return ("bronze", "silver", "gold")[min(2, i * 3 // count)]


def medal_ladder(value, steps, label):
    medals = [{"step": s, "label": label(s), "earned": value >= s, "tier": _tier(i, len(steps))} for i, s in enumerate(steps)]
    nxt = next((s for s in steps if value < s), None)
    prev = max([s for s in steps if value >= s], default=0)
    return {"medals": medals, "next": nxt, "next_label": label(nxt) if nxt else None,
            "progress": 1.0 if nxt is None else (value - prev) / (nxt - prev) if nxt > prev else 0.0,
            "earned": sum(1 for m in medals if m["earned"])}


def lifetime(client_id):
    count, volume = db.session.query(db.func.count(Workout.id), db.func.coalesce(db.func.sum(Workout.volume), 0)).filter(
        Workout.client_id == client_id, Workout.finished_at.isnot(None)).one()
    volume = float(volume or 0)
    return {
        "workouts": count, "volume": volume, "volume_label": tonnes(volume),
        "volume_medals": medal_ladder(volume, VOLUME_MEDALS, tonnes),
        "workout_medals": medal_ladder(count, WORKOUT_MEDALS,
                                       lambda n: t("1 workout") if n == 1 else t("{n} workouts", n=f"{n:,}")),
    }


def new_medals(client_id, workout):
    """Medals this finished workout earned: the milestones its volume and its number crossed."""
    before = Workout.query.filter(Workout.client_id == client_id, Workout.finished_at.isnot(None),
                                  Workout.finished_at < workout.finished_at)
    count_before = before.count()
    volume_before = float(db.session.query(db.func.coalesce(db.func.sum(Workout.volume), 0)).filter(
        Workout.client_id == client_id, Workout.finished_at.isnot(None),
        Workout.finished_at < workout.finished_at).scalar() or 0)
    volume_after = volume_before + float(workout.volume or 0)
    out = []
    for i, step in enumerate(VOLUME_MEDALS):
        if volume_before < step <= volume_after:
            out.append({"tier": _tier(i, len(VOLUME_MEDALS)), "text": t("{amount} lifted in total", amount=tonnes(step))})
    for i, step in enumerate(WORKOUT_MEDALS):
        if count_before < step <= count_before + 1:
            out.append({"tier": _tier(i, len(WORKOUT_MEDALS)),
                        "text": t("Your first workout") if step == 1 else t("{n} workouts done", n=step)})
    return out


# =========================
# Ranges, buckets, streak
# =========================
def local_midnight_utc(day):
    """Naive UTC time of the local midnight that starts `day` (the database keeps naive UTC)."""
    return datetime.combine(day, time(), tzinfo=APP_TZ).astimezone(timezone.utc).replace(tzinfo=None)


def week_start(day):
    return day - timedelta(days=day.weekday())


def week_streak(days, today):
    """Weeks in a row with a workout, up to this week. A week without one yet doesn't break it
    until it is over."""
    weeks = {week_start(d) for d in days}
    week = week_start(today)
    if week not in weeks:
        week -= timedelta(days=7)
    streak = 0
    while week in weeks:
        streak += 1
        week -= timedelta(days=7)
    return streak


def _add_months(day, n):
    m = day.month - 1 + n
    return date(day.year + m // 12, m % 12 + 1, 1)


def buckets(range_days, today, first_day):
    """[(start, end_exclusive, short label, long label)] for the chart of a range."""
    out = []
    if range_days == 7:
        for i in range(6, -1, -1):
            d = today - timedelta(days=i)
            out.append((d, d + timedelta(days=1), weekday_name(d)[:3], f"{weekday_name(d)}, {d.day} {month_name(d.month)}"))
    elif range_days in (30, 90):
        last = week_start(today)
        count = 5 if range_days == 30 else 13
        for i in range(count - 1, -1, -1):
            s = last - timedelta(days=7 * i)
            out.append((s, s + timedelta(days=7), f"{s.day}/{s.month}", t("Week of {day}", day=f"{s.day} {month_name(s.month)}")))
    else:
        if range_days == 365:
            start = _add_months(today.replace(day=1), -11)
        else:
            start = (first_day or today).replace(day=1)
            # Very long histories: at most three years of months on the chart.
            start = max(start, _add_months(today.replace(day=1), -35))
        m = start
        while m <= today:
            nxt = _add_months(m, 1)
            out.append((m, nxt, month_name(m.month)[:3], f"{month_name(m.month)} {m.year}"))
            m = nxt
    return out


def range_key():
    key = request.args.get("range") or "30"
    return key if key in [r[0] for r in RANGES] else "30"


def client_stats(client, key):
    days = dict((k, d) for k, d, _ in RANGES)[key]
    today = local_today()
    start_day = today - timedelta(days=days - 1) if days else None
    query = Workout.query.filter(Workout.client_id == client.id, Workout.finished_at.isnot(None))
    if start_day:
        query = query.filter(Workout.started_at >= local_midnight_utc(start_day))
    rows = query.order_by(Workout.started_at).all()
    ids = [w.id for w in rows]
    set_rows = (db.session.query(WorkoutSet.exercise_id, WorkoutSet.set_type).filter(WorkoutSet.workout_id.in_(ids)).all()
                if ids else [])
    muscles = sets_per_muscle(set_rows)

    local_days = [(to_local(w.started_at).date(), w) for w in rows]
    first_day = local_days[0][0] if local_days else None
    chart = []
    for start, end, short, long in buckets(days, today, first_day):
        inside = [w for d, w in local_days if start <= d < end]
        chart.append({"short": short, "long": long, "workouts": len(inside),
                      "volume": round(sum(float(w.volume or 0) for w in inside)),
                      "minutes": round(sum(w.seconds or 0 for w in inside) / 60)})
    all_days = [to_local(s).date() for (s,) in db.session.query(Workout.started_at).filter(
        Workout.client_id == client.id, Workout.finished_at.isnot(None))]
    ranked = sorted(muscles.items(), key=lambda kv: -kv[1])
    top = ranked[0][1] if ranked else 0
    return {
        "workouts": len(rows),
        "duration": duration_label(sum(w.seconds or 0 for w in rows)),
        "volume": sum(float(w.volume or 0) for w in rows),
        "sets": sum(w.set_count or 0 for w in rows),
        "records": sum(w.record_count or 0 for w in rows),
        "streak": week_streak(all_days, today),
        "chart": chart,
        "map": muscle_map(muscles),
        "muscles": [{"name": m, "label": t(m), "sets": sets_label(n), "share": n / top if top else 0} for m, n in ranked],
    }


def this_week(client_id):
    today = local_today()
    rows = Workout.query.filter(Workout.client_id == client_id, Workout.finished_at.isnot(None),
                                Workout.started_at >= local_midnight_utc(week_start(today))).all()
    days = [to_local(s).date() for (s,) in db.session.query(Workout.started_at).filter(
        Workout.client_id == client_id, Workout.finished_at.isnot(None))]
    return {"workouts": len(rows), "volume": sum(float(w.volume or 0) for w in rows), "streak": week_streak(days, today)}


# =========================
# Page
# =========================
@app.route("/train/<int:client_id>/stats")
@login_required
def train_stats(client_id):
    client = library_client(client_id)
    key = range_key()
    return render_template(
        "train/stats.html",
        nav="train",
        client=client,
        title_text=library_title(client),
        coach_viewing_client=is_admin() and not is_personal(client),
        ranges=[(k, t(label)) for k, _, label in RANGES],
        range=key,
        stats=client_stats(client, key),
        life=lifetime(client.id),
        active=active_workout(client.id),
        chart_metrics=[("workouts", t("Workouts"), ""), ("volume", t("Volume"), "kg"), ("minutes", t("Time"), t("min"))],
    )


@app.context_processor
def inject_train_stats():
    return {"routine_muscle_map": routine_muscle_map, "workout_muscle_map": workout_muscle_map,
            "this_week_stats": this_week, "new_medals": new_medals}
