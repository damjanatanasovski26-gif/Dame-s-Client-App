"""Dishes: a named set of ingredients (foods from the food list, each with its own amount).

A saved dish is a template: logging it copies its ingredients into the diary as one entry per
ingredient, sharing a dish_group, so the diary shows the dish as one row with the combined
calories and macros, while day totals, reports and exports keep adding up plain foods.
A logged dish can be changed afterwards (amounts, units, ingredients added or removed); that
changes the diary only, not the saved dish.

Imported at the end of app.py.
"""

import uuid

from flask import abort, jsonify, request

from app import (
    Client, FoodItem, FoodLogEntry, LOG_UNITS, app, build_food_log_entry, build_nutrition_summary,
    current_client_id, db, food_picker_payload, food_unit_sizes, get_accessible_food, get_or_404, is_admin,
    local_today, login_required, normalize_meal_type, nutrition_max_date, nutrition_redirect,
    nutrition_summary_payload, nutrition_targets, parse_iso_date, serialize_dish_row, set_log_amount, t, utc_now,
)

NAME_MAX = 120
MAX_INGREDIENTS = 40
MAX_AMOUNT = 100_000


class Dish(db.Model):
    __tablename__ = "dish"
    id = db.Column(db.Integer, primary_key=True)
    client_id = db.Column(db.Integer, db.ForeignKey("client.id"), nullable=False, index=True)
    name = db.Column(db.String(NAME_MAX), nullable=False)
    # [{"food_id", "amount", "unit"}] in order; unit as the log forms name it ("g", "serving", ...).
    items = db.Column(db.JSON, nullable=False, default=list)
    created_at = db.Column(db.DateTime, nullable=False, default=utc_now)
    updated_at = db.Column(db.DateTime, nullable=False, default=utc_now)
    deleted_at = db.Column(db.DateTime, nullable=True)  # removed from the list; the diary keeps its copies


def delete_client_dishes(client_id):
    Dish.query.filter_by(client_id=client_id).delete(synchronize_session=False)


def client_or_403(client_id):
    if not is_admin() and current_client_id() != client_id:
        abort(403)
    return get_or_404(Client, client_id)


def own_dish(client, dish_id):
    dish = db.session.get(Dish, dish_id)
    if not dish or dish.client_id != client.id or dish.deleted_at:
        abort(404)
    return dish


# =========================
# Ingredients
# =========================
def portion_values(client_id, food, amount, unit, sizes=None):
    """{"calories", "protein", "carbs", "fat"} and grams (or None) for amount x unit, or (None, None)."""
    size = None
    if unit in food.generic_units():
        sizes = sizes if sizes is not None else food_unit_sizes(client_id, [food.id])
        size = sizes.get(food.id, {}).get(unit)
    portion = food.portion(amount, unit, size)
    if not portion:
        return None, None
    factor, grams = portion
    values = {key: round(getattr(food, column) * factor, 1) for key, column in (
        ("calories", "calories_per_100g"), ("protein", "protein_per_100g"),
        ("carbs", "carbs_per_100g"), ("fat", "fat_per_100g"))}
    return values, grams


def clean_name(value):
    name = " ".join(str(value or "").split())[:NAME_MAX]
    if not name:
        raise ValueError(t("Give the dish a name."))
    return name


def clean_items(client_id, raw, existing=None):
    """What the page sends -> [{"food", "amount", "unit", "log"}]. Raises ValueError with a message.

    existing: {log id: entry} of a logged dish; an item naming one of them keeps that entry
    (and may use its food even if the food has since left the list).
    """
    if not isinstance(raw, list) or not raw:
        raise ValueError(t("Add at least one ingredient."))
    if len(raw) > MAX_INGREDIENTS:
        raise ValueError(t("A dish can have up to {n} ingredients.", n=MAX_INGREDIENTS))
    existing = existing or {}
    items = []
    for entry in raw:
        if not isinstance(entry, dict):
            raise ValueError(t("Something went wrong. Try again."))
        log = existing.get(_int(entry.get("log_id")))
        food = log.food if log is not None else get_accessible_food(client_id, _int(entry.get("food_id")))
        if food is None:
            raise ValueError(t("One of the ingredients isn't in the food list any more."))
        unit = entry.get("unit") if entry.get("unit") in LOG_UNITS else "g"
        try:
            amount = float(str(entry.get("amount")).replace(",", "."))
        except (TypeError, ValueError):
            amount = 0
        if not 0 < amount <= MAX_AMOUNT:
            raise ValueError(t("Enter an amount for {name}.", name=food.name))
        items.append({"food": food, "amount": round(amount, 2), "unit": unit, "log": log})
    sizes = food_unit_sizes(client_id, {i["food"].id for i in items})
    for item in items:
        same = item["log"] is not None and item["unit"] == item["log"].unit_kind
        if not same and portion_values(client_id, item["food"], item["amount"], item["unit"], sizes)[0] is None:
            raise ValueError(t("{name} can't be measured that way. Choose one of its units.", name=item["food"].name))
    return items


def _int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def dish_library(client_id):
    """The client's saved dishes for the page: ingredients with their foods, and totals."""
    dishes = Dish.query.filter_by(client_id=client_id, deleted_at=None).order_by(Dish.name, Dish.id).all()
    food_ids = {i.get("food_id") for d in dishes for i in (d.items or [])}
    foods = {f.id: f for f in FoodItem.query.filter(FoodItem.id.in_(list(food_ids) or [0]))}
    sizes = food_unit_sizes(client_id, food_ids)
    out = []
    for d in dishes:
        items, totals = [], {"calories": 0, "protein": 0, "carbs": 0, "fat": 0}
        for i in d.items or []:
            food = foods.get(i.get("food_id"))
            if not food or food.deleted_at:
                continue  # a food removed from the list drops out of the dish
            values, _ = portion_values(client_id, food, i.get("amount") or 0, i.get("unit") or "g", sizes)
            for key in totals:
                totals[key] += (values or {}).get(key, 0)
            items.append({"food": food_picker_payload(food), "amount": i.get("amount"), "unit": i.get("unit") or "g"})
        out.append({"id": d.id, "name": d.name, "items": items, **{k: round(v, 1) for k, v in totals.items()}})
    return out


app.jinja_env.globals["dish_library"] = dish_library


def dish_rows_payload(meal_sections):
    """{group: the logged dish as the page's script gets it} for the dishes in a day's meals."""
    return {row["dish"]["group"]: serialize_dish_row(row["dish"])
            for meal in meal_sections for row in meal.get("rows", []) if row["dish"]}


app.jinja_env.globals["dish_rows_payload"] = dish_rows_payload


def day_response(client, day, message, extra=None):
    logs = (FoodLogEntry.query.filter_by(client_id=client.id, logged_for=day)
            .order_by(FoodLogEntry.created_at.desc(), FoodLogEntry.id.desc()).all())
    body = {"success": True, "message": message,
            "nutrition_summary": nutrition_summary_payload(build_nutrition_summary(logs, nutrition_targets(client)))}
    body.update(extra or {})
    return jsonify(body)


def error(message, status=400):
    return jsonify({"success": False, "error": message}), status


# =========================
# Saved dishes
# =========================
@app.route("/client/<int:client_id>/nutrition/dishes/save", methods=["POST"])
@login_required
def save_dish(client_id):
    client = client_or_403(client_id)
    data = request.get_json(silent=True) or {}
    try:
        name = clean_name(data.get("name"))
        items = clean_items(client.id, data.get("items"))
    except ValueError as exc:
        return error(str(exc))
    dish = own_dish(client, _int(data.get("id"))) if data.get("id") else Dish(client_id=client.id)
    dish.name = name
    dish.items = [{"food_id": i["food"].id, "amount": i["amount"], "unit": i["unit"]} for i in items]
    dish.updated_at = utc_now()
    db.session.add(dish)
    db.session.commit()
    return jsonify({"success": True, "message": t("Dish saved."), "dish_id": dish.id, "dishes": dish_library(client.id)})


@app.route("/client/<int:client_id>/nutrition/dishes/<int:dish_id>/delete", methods=["POST"])
@login_required
def delete_dish(client_id, dish_id):
    client = client_or_403(client_id)
    dish = own_dish(client, dish_id)
    dish.deleted_at = utc_now()
    db.session.commit()
    return jsonify({"success": True, "message": t("Dish removed. It stays in the diary where you logged it."),
                    "dishes": dish_library(client.id)})


# =========================
# Logging a dish, and changing it in the diary
# =========================
def _entry(client, item, day, meal, name, group, dish_id):
    form = {"amount": str(item["amount"]), "unit": item["unit"], "meal_type": meal}
    entry, err = build_food_log_entry(client.id, item["food"], day, form)
    if err:
        raise ValueError(err)
    entry.dish_group, entry.dish_name, entry.dish_id = group, name, dish_id
    return entry


@app.route("/client/<int:client_id>/nutrition/dishes/log", methods=["POST"])
@login_required
def log_dish(client_id):
    """Log a dish: from a saved one (dish_id, amounts as changed for this time), or a new one,
    saved to the list too when "save" is set."""
    client = client_or_403(client_id)
    data = request.get_json(silent=True) or {}
    day = parse_iso_date(data.get("logged_for")) or local_today()
    if day > nutrition_max_date():
        return error(t("You can plan meals at most one day ahead."))
    meal = normalize_meal_type(data.get("meal_type"))
    try:
        name = clean_name(data.get("name"))
        items = clean_items(client.id, data.get("items"))
    except ValueError as exc:
        return error(str(exc))
    dish = own_dish(client, _int(data.get("dish_id"))) if data.get("dish_id") else None
    extra = {}
    if dish is None and data.get("save"):
        dish = Dish(client_id=client.id, name=name,
                    items=[{"food_id": i["food"].id, "amount": i["amount"], "unit": i["unit"]} for i in items])
        db.session.add(dish)
        db.session.flush()
        extra["saved"] = True
    group = uuid.uuid4().hex
    try:
        for item in items:
            db.session.add(_entry(client, item, day, meal, name, group, dish.id if dish else None))
    except ValueError as exc:
        db.session.rollback()
        return error(str(exc))
    db.session.commit()
    if extra:
        extra["dishes"] = dish_library(client.id)
    return day_response(client, day, t("{name} logged.", name=name), extra)


def group_entries(client, group):
    entries = (FoodLogEntry.query.filter_by(client_id=client.id, dish_group=group)
               .order_by(FoodLogEntry.id).all()) if group else []
    if not entries:
        abort(404)
    return entries


@app.route("/client/<int:client_id>/nutrition/dish-logs/<group>/edit", methods=["POST"])
@login_required
def edit_logged_dish(client_id, group):
    """Save a logged dish as changed: items naming a log_id keep that entry (new amount/unit),
    items without one are added, entries left out are removed."""
    client = client_or_403(client_id)
    entries = group_entries(client, group)
    data = request.get_json(silent=True) or {}
    by_id = {e.id: e for e in entries}
    try:
        name = clean_name(data.get("name") or entries[0].dish_name)
        items = clean_items(client.id, data.get("items"), existing=by_id)
    except ValueError as exc:
        return error(str(exc))
    meal = normalize_meal_type(data.get("meal_type") or entries[0].meal_type)
    first = entries[0]
    kept = set()
    try:
        for item in items:
            log = item["log"]
            if log is not None and log.id not in kept:
                err = set_log_amount(client.id, log, item["amount"], item["unit"])
                if err:
                    raise ValueError(err)
                kept.add(log.id)
            else:
                new = _entry(client, item, first.logged_for, meal, name, group, first.dish_id)
                new.created_at = first.created_at  # stays where the dish is in the meal
                db.session.add(new)
    except ValueError as exc:
        db.session.rollback()
        return error(str(exc))
    for e in entries:
        if e.id not in kept:
            db.session.delete(e)
        else:
            e.meal_type, e.dish_name = meal, name
    db.session.commit()
    return day_response(client, first.logged_for, t("Dish updated."))


@app.route("/client/<int:client_id>/nutrition/dish-logs/<group>/delete", methods=["POST"])
@login_required
def delete_logged_dish(client_id, group):
    client = client_or_403(client_id)
    entries = group_entries(client, group)
    day = entries[0].logged_for
    for e in entries:
        db.session.delete(e)
    db.session.commit()
    return nutrition_redirect(client.id, msg="Dish removed from the diary.", logged_for=day)
