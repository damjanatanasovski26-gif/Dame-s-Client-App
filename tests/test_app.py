import base64
import io
import os
import shutil
import tempfile
import unittest
from datetime import date, datetime, timedelta, timezone
from io import BytesIO
from unittest.mock import Mock, patch
from urllib.error import HTTPError, URLError

from sqlalchemy import event, text
from sqlalchemy.engine import Engine
from werkzeug.security import check_password_hash, generate_password_hash
from openpyxl import Workbook

# The database must be chosen BEFORE app is imported: Flask-SQLAlchemy creates its engine at
# import time, so changing SQLALCHEMY_DATABASE_URI later has no effect and every setUp's
# drop_all() would wipe whatever database .env points at.
_fd, TEST_DB_PATH = tempfile.mkstemp(prefix="trainer_test_", suffix=".db")
os.close(_fd)
os.environ["TRAINER_DATABASE_URI"] = f"sqlite:///{TEST_DB_PATH}"
os.environ.pop("DATABASE_URL", None)

from app import app, db, ChatPhoto, add_months, get_current_plan, local_today, payment_due_date, send_due_payment_reminders, MembershipPause, Message, BudgetDay, BudgetWeek, Client, ClientGoal, ClientNote, FoodItem, FoodLogEntry, Measurement, Payment, PaymentReminderLog, PushSubscription, SessionLog, StrengthLogEntry, User, WeightReminderLog, import_capnutra_foods, seed_admin, is_probable_nutrition_label, parse_capnutra_food_rows, parse_capnutra_total_pages, parse_label_text, scan_label_file_text, seed_reference_foods
import app as app_module
import exercise_library
import training
import workouts
import train_stats
import workout_import
import dishes


@event.listens_for(Engine, "connect")
def _enable_sqlite_foreign_keys(dbapi_connection, _record):
    # Production runs on PostgreSQL, which enforces foreign keys; make the SQLite test DB do the same.
    if dbapi_connection.__class__.__module__.startswith("sqlite3"):
        dbapi_connection.execute("PRAGMA foreign_keys=ON")


class TrainerAppTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.db_path = TEST_DB_PATH
        app.config.update(
            TESTING=True,
            SQLALCHEMY_TRACK_MODIFICATIONS=False,
            CSRF_ENABLED=False,
        )
        # Every test drops all tables. Refuse to run against anything but the temp file.
        with app.app_context():
            actual = os.path.abspath(db.engine.url.database or "")
        if actual != os.path.abspath(TEST_DB_PATH):
            raise RuntimeError(f"Tests are connected to {db.engine.url!r}, not the temp test database. Aborting.")

    @classmethod
    def tearDownClass(cls):
        with app.app_context():
            db.session.remove()
            db.engine.dispose()
        if os.path.exists(cls.db_path):
            os.remove(cls.db_path)

    def setUp(self):
        self.client = app.test_client()
        with app.app_context():
            db.drop_all()
            db.create_all()

    def tearDown(self):
        with app.app_context():
            db.session.remove()

    def _create_client(self, name="Client A", weekly_sessions=3):
        with app.app_context():
            c = Client(name=name, weekly_sessions=weekly_sessions)
            db.session.add(c)
            db.session.commit()
            return c.id

    def _create_user(self, username, password, role="client", client_id=None):
        with app.app_context():
            u = User(
                username=username,
                password_hash=generate_password_hash(password),
                role=role,
                client_id=client_id,
            )
            db.session.add(u)
            db.session.commit()
            return u.id

    def _login(self, username, password):
        return self.client.post(
            "/login",
            data={"username": username, "password": password},
            follow_redirects=True,
        )

    def test_client_payments_tab_redirects_to_info(self):
        client_id = self._create_client(name="Alice")
        self._create_user("alice_user", "pass123", role="client", client_id=client_id)

        self._login("alice_user", "pass123")
        resp = self.client.get(f"/client/{client_id}?tab=payments", follow_redirects=False)

        self.assertEqual(resp.status_code, 302)
        location = resp.headers.get("Location", "")
        self.assertIn(f"/client/{client_id}", location)
        self.assertIn("tab=info", location)

    def test_strength_tab_is_admin_only(self):
        client_id = self._create_client(name="Alice")
        self._create_user("alice_user", "pass123", role="client", client_id=client_id)

        self._login("alice_user", "pass123")
        resp = self.client.get(f"/client/{client_id}", follow_redirects=False)
        self.assertEqual(resp.status_code, 200)
        self.assertNotIn(b">Strength<", resp.data)

        resp = self.client.get(f"/client/{client_id}?tab=strength", follow_redirects=False)
        self.assertEqual(resp.status_code, 302)
        self.assertIn("tab=info", resp.headers.get("Location", ""))

        resp = self.client.get(f"/client/{client_id}/strength/poster.png", follow_redirects=False)
        self.assertEqual(resp.status_code, 403)

    def test_admin_can_create_client_login(self):
        client_id = self._create_client(name="Bob")
        self._create_user("admin", "admin123", role="admin")

        self._login("admin", "admin123")
        self.client.post(
            f"/client/{client_id}/create-login",
            data={"username": "bob_client", "password": "temp123"},
            follow_redirects=True,
        )

        with app.app_context():
            created = User.query.filter_by(username="bob_client").first()
            self.assertIsNotNone(created)
            self.assertEqual(created.role, "client")
            self.assertEqual(created.client_id, client_id)

    def test_admin_can_enable_budget_access_for_client(self):
        client_id = self._create_client(name="Budget Client")
        self._create_user("admin", "admin123", role="admin")
        client_user_id = self._create_user("budget_client", "pass123", client_id=client_id)
        self._login("admin", "admin123")

        response = self.client.post(
            f"/client/{client_id}/budget-access",
            data={"enabled": "1"},
            follow_redirects=False,
        )
        self.assertEqual(response.status_code, 302)
        with app.app_context():
            self.assertTrue(db.session.get(User, client_user_id).budget_access)

    def test_budget_entries_are_isolated_by_account(self):
        client_id = self._create_client(name="Budget Client")
        admin_id = self._create_user("admin", "admin123", role="admin")
        client_user_id = self._create_user("budget_client", "pass123", client_id=client_id)
        with app.app_context():
            db.session.get(User, client_user_id).budget_access = True
            db.session.commit()

        self._login("admin", "admin123")
        self.client.post("/admin/budget/set-weekly", data={"week_start": "2026-10-19", "weekly_budget": "7000"})
        self.client.post("/admin/budget/log-day", data={"day": "2026-10-19", "spent": "1000"})
        self.client.get("/logout")

        self._login("budget_client", "pass123")
        self.client.post("/admin/budget/set-weekly", data={"week_start": "2026-10-19", "weekly_budget": "3500"})
        self.client.post("/admin/budget/log-day", data={"day": "2026-10-19", "spent": "500"})

        with app.app_context():
            self.assertEqual(BudgetWeek.query.filter_by(user_id=admin_id).one().weekly_budget, 7000)
            self.assertEqual(BudgetDay.query.filter_by(user_id=admin_id).one().spent, 1000)
            self.assertEqual(BudgetWeek.query.filter_by(user_id=client_user_id).one().weekly_budget, 3500)
            self.assertEqual(BudgetDay.query.filter_by(user_id=client_user_id).one().spent, 500)

    def test_session_limit_blocks_extra_session(self):
        client_id = self._create_client(name="Charlie", weekly_sessions=3)
        self._create_user("admin", "admin123", role="admin")
        self._login("admin", "admin123")

        for i in range(3):
            resp = self.client.post(
                f"/client/{client_id}/sessions/add",
                data={"note": f"session {i + 1}"},
                follow_redirects=True,
            )
            self.assertEqual(resp.status_code, 200)
            self.assertIn(b"Session logged", resp.data)

        blocked = self.client.post(
            f"/client/{client_id}/sessions/add",
            data={"note": "session 4"},
            follow_redirects=True,
        )
        self.assertEqual(blocked.status_code, 200)
        self.assertIn(b"Weekly limit reached", blocked.data)

        with app.app_context():
            self.assertEqual(SessionLog.query.filter_by(client_id=client_id).count(), 3)

    def test_admin_cannot_delete_record_using_wrong_client_path(self):
        client_a = self._create_client(name="A")
        client_b = self._create_client(name="B")
        self._create_user("admin", "admin123", role="admin")
        self._login("admin", "admin123")

        with app.app_context():
            m = Measurement(client_id=client_a)
            s = SessionLog(client_id=client_a, note="test")
            p = Payment(
                client_id=client_a,
                start_date=date(2026, 1, 1),
                months=1,
                sessions_per_week=3,
                monthly_price=5000,
                amount_paid=5000,
            )
            db.session.add_all([m, s, p])
            db.session.commit()
            m_id, s_id, p_id = m.id, s.id, p.id

        r1 = self.client.post(f"/client/{client_b}/stats/delete/{m_id}", data={}, follow_redirects=False)
        r2 = self.client.post(f"/client/{client_b}/sessions/delete/{s_id}", data={}, follow_redirects=False)
        r3 = self.client.post(f"/client/{client_b}/payments/delete/{p_id}", data={}, follow_redirects=False)

        self.assertEqual(r1.status_code, 404)
        self.assertEqual(r2.status_code, 404)
        self.assertEqual(r3.status_code, 404)

    def test_client_cannot_open_other_client_profile(self):
        first_client_id = self._create_client(name="Dora")
        second_client_id = self._create_client(name="Evan")
        self._create_user("dora_user", "pass123", role="client", client_id=first_client_id)

        self._login("dora_user", "pass123")
        resp = self.client.get(f"/client/{second_client_id}", follow_redirects=False)

        self.assertEqual(resp.status_code, 403)

    def test_deactivated_user_cannot_login(self):
        client_id = self._create_client(name="Frank")
        self._create_user("frank_user", "pass123", role="disabled", client_id=client_id)

        resp = self.client.post(
            "/login",
            data={"username": "frank_user", "password": "pass123"},
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Account is deactivated", resp.data)

    def test_csrf_blocks_post_without_token_when_enabled(self):
        app.config["CSRF_ENABLED"] = True
        try:
            resp = self.client.post(
                "/login",
                data={"username": "x", "password": "y"},
                follow_redirects=False,
            )
            self.assertEqual(resp.status_code, 400)
            self.assertIn(b"Invalid CSRF token", resp.data)
        finally:
            app.config["CSRF_ENABLED"] = False

    def test_login_is_locked_after_repeated_failures(self):
        self._create_user("admin", "admin123", role="admin")
        app.config["LOGIN_MAX_ATTEMPTS"] = 3
        app.config["LOGIN_WINDOW_SECONDS"] = 300
        app.config["LOGIN_LOCK_SECONDS"] = 600

        for _ in range(3):
            resp = self.client.post(
                "/login",
                data={"username": "admin", "password": "wrong-password"},
                follow_redirects=True,
            )
            self.assertEqual(resp.status_code, 200)
            self.assertIn(b"Invalid username or password", resp.data)

        blocked = self.client.post(
            "/login",
            data={"username": "admin", "password": "wrong-password"},
            follow_redirects=True,
        )
        self.assertEqual(blocked.status_code, 200)
        self.assertIn(b"Too many attempts", blocked.data)

    def test_client_can_add_food_and_log_it(self):
        client_id = self._create_client(name="Nina")
        self._create_user("nina_user", "pass123", role="client", client_id=client_id)

        self._login("nina_user", "pass123")
        self.client.post(
            f"/client/{client_id}/nutrition/foods/add",
            data={
                "name": "Greek Yogurt",
                "brand": "Test Brand",
                "calories_per_100g": "63",
                "protein_per_100g": "10.2",
                "carbs_per_100g": "3.6",
                "fat_per_100g": "0.4",
                "nutrition_date": "2026-03-21",
            },
            follow_redirects=True,
        )

        with app.app_context():
            food = FoodItem.query.filter_by(client_id=client_id, name="Greek Yogurt").first()
            self.assertIsNotNone(food)
            food_id = food.id

        resp = self.client.post(
            f"/client/{client_id}/nutrition/logs/add",
            data={
                "food_id": str(food_id),
                "meal_type": "breakfast",
                "quantity_grams": "200",
                "logged_for": "2026-03-21",
                "note": "post training",
            },
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Food logged", resp.data)
        self.assertIn(b"Greek Yogurt", resp.data)
        self.assertIn(b"126", resp.data)

        with app.app_context():
            log = FoodLogEntry.query.filter_by(client_id=client_id).first()
            self.assertIsNotNone(log)
            self.assertEqual(log.meal_type, "breakfast")
            self.assertEqual(log.logged_for.isoformat(), "2026-03-21")
            self.assertAlmostEqual(log.calories, 126.0)
            self.assertAlmostEqual(log.protein, 20.4)

    def test_calorie_target_updates_on_nutrition_tab(self):
        client_id = self._create_client(name="Omar")
        self._create_user("admin", "admin123", role="admin")
        self._login("admin", "admin123")

        resp = self.client.post(
            f"/client/{client_id}/nutrition/target",
            data={"daily_calorie_target": "2400", "nutrition_date": "2026-03-21"},
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Daily calorie target updated", resp.data)
        self.assertIn(b'<span class="nutrition-ring-goal">2,400</span>', resp.data)

        with app.app_context():
            client = db.session.get(Client, client_id)
            self.assertEqual(client.daily_calorie_target, 2400)

    def test_ajax_calorie_target_returns_integer_macro_goals(self):
        client_id = self._create_client(name="Tara")
        self._create_user("tara_user", "pass123", role="client", client_id=client_id)
        self._login("tara_user", "pass123")

        resp = self.client.post(
            f"/client/{client_id}/nutrition/update-target-ajax",
            data={"daily_calorie_target": "2400", "nutrition_date": "2026-03-21"},
        )

        self.assertEqual(resp.status_code, 200)
        summary = resp.get_json()["nutrition_summary"]
        self.assertEqual(summary["protein_goal"], 210)
        self.assertEqual(summary["carbs_goal"], 240)
        self.assertEqual(summary["fat_goal"], 67)
        self.assertIsInstance(summary["protein_goal"], int)

    def test_can_import_food_from_search_results_stored_in_session(self):
        client_id = self._create_client(name="Iva")
        self._create_user("admin", "admin123", role="admin")
        self._login("admin", "admin123")

        with self.client.session_transaction() as sess:
            sess[f"nutrition_search_results_{client_id}"] = [{
                "name": "Skyr",
                "brand": "Imported",
                "source": "openfoodfacts",
                "source_ref": "12345",
                "barcode": "5310000000000",
                "calories_per_100g": 63.0,
                "protein_per_100g": 11.0,
                "carbs_per_100g": 3.8,
                "fat_per_100g": 0.2,
            }]

        resp = self.client.post(
            f"/client/{client_id}/nutrition/import",
            data={"result_index": "0", "nutrition_date": "2026-03-21"},
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Food imported into the shared library", resp.data)

        with app.app_context():
            food = FoodItem.query.filter_by(source="openfoodfacts", source_ref="12345").first()
            self.assertIsNotNone(food)
            self.assertEqual(food.barcode, "5310000000000")

    def test_payment_without_plan_type_rejects_ambiguous_amount(self):
        client_id = self._create_client(name="Pay Client")
        self._create_user("admin_pay", "pass123", role="admin")
        self._login("admin_pay", "pass123")

        resp = self.client.post(
            f"/client/{client_id}/payments/add",
            data={
                "start_date": "01/03/2026",
                "amount_paid": "35000",
                "note": "bulk",
            },
            follow_redirects=True,
        )

        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Choose a plan type", resp.data)
        with app.app_context():
            payment = Payment.query.filter_by(client_id=client_id).first()
            self.assertIsNone(payment)

    def test_progress_photo_rejects_non_image_upload(self):
        client_id = self._create_client(name="Photo Client")
        self._create_user("photo_user", "pass123", role="client", client_id=client_id)
        self._login("photo_user", "pass123")

        resp = self.client.post(
            f"/client/{client_id}/photos/upload",
            data={
                "note": "not an image",
                "photo": (BytesIO(b"not really an image"), "fake.jpg"),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )

        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"valid image", resp.data)

    def test_parse_label_text_extracts_macros_from_english_label(self):
        parsed = parse_label_text(
            "Energy 250 kcal\nFat 10 g\nCarbohydrates 20 g\nProtein 8 g"
        )
        self.assertEqual(parsed["calories"], 250.0)
        self.assertEqual(parsed["fat"], 10.0)
        self.assertEqual(parsed["carbs"], 20.0)
        self.assertEqual(parsed["protein"], 8.0)

    def test_parse_label_text_extracts_macros_from_macedonian_label(self):
        parsed = parse_label_text(
            "\u0415\u043d\u0435\u0440\u0433\u0438\u0458\u0430 310 kcal\n"
            "\u041c\u0430\u0441\u0442\u0438 12 g\n"
            "\u0408\u0430\u0433\u043b\u0435\u0445\u0438\u0434\u0440\u0430\u0442\u0438 42 g\n"
            "\u041f\u0440\u043e\u0442\u0435\u0438\u043d\u0438 9 g"
        )
        self.assertEqual(parsed["calories"], 310.0)
        self.assertEqual(parsed["fat"], 12.0)
        self.assertEqual(parsed["carbs"], 42.0)
        self.assertEqual(parsed["protein"], 9.0)

    def test_parse_label_text_extracts_macros_from_albanian_label(self):
        parsed = parse_label_text(
            "Vlera energjetike 180 kcal\n"
            "Yndyrna 4,5 g\n"
            "Karbohidrate 22 g\n"
            "Proteina 7 g"
        )
        self.assertEqual(parsed["calories"], 180.0)
        self.assertEqual(parsed["fat"], 4.5)
        self.assertEqual(parsed["carbs"], 22.0)
        self.assertEqual(parsed["protein"], 7.0)

    def test_parse_label_text_tolerates_common_ocr_noise(self):
        parsed = parse_label_text(
            "Enep.BpeuHoci/Energy 1 33kcal659K\n"
            "Mactu | Fat Bg\n"
            "Заситени масти / Saturated fat 2g\n"
            "Protein 2g\n"
        )
        self.assertEqual(parsed["calories"], 133.0)
        self.assertEqual(parsed["fat"], 6.0)
        self.assertEqual(parsed["protein"], 2.0)

    def test_parse_label_text_pairs_columnar_google_vision_label_values(self):
        parsed = parse_label_text(
            "PER 100 g\n"
            "Energy\n"
            "Fat\n"
            "of which\n"
            "- Saturates\n"
            "Carbohydrate\n"
            "of which\n"
            "- Sugars\n"
            "Protein\n"
            "Salt\n"
            "1583 kJ/\n"
            "373 kcal\n"
            "2,4 g\n"
            "1,6 g\n"
            "9,9 g\n"
            "5,3 g\n"
            "78 g\n"
            "0,5 g"
        )
        self.assertEqual(parsed["calories"], 373.0)
        self.assertEqual(parsed["fat"], 2.4)
        self.assertEqual(parsed["carbs"], 9.9)
        self.assertEqual(parsed["protein"], 78.0)

    def test_parse_label_text_pairs_bilingual_columnar_label_values(self):
        parsed = parse_label_text(
            "\u041d\u0443\u0442\u0440\u0438\u0442\u0438\u0432\u043d\u0438 \u0432\u0440\u0435\u0434\u043d\u043e\u0441\u0442\u0438\n"
            "Nutrition Facts\n"
            "Per 100g\n"
            "\u0415\u043d\u0435\u0440.\u0432\u0440\u0435\u0434\u043d\u043e\u0441\u0442/Energy 133kcal/559kJ\n"
            "\u041c\u0430\u0441\u0442\u0438 / Fat\n"
            "\u0417\u0430\u0441\u0438\u0442\u0435\u043d\u0438 \u043c\u0430\u0441\u0442\u0438 / Saturated fat\n"
            "\u0408\u0430\u0433\u043b\u0435\u0445\u0438\u0434\u0440\u0430\u0442\u0438 / Carbohydrates\n"
            "\u0428\u0435\u045c\u0435\u0440\u0438 / Sugar\n"
            "\u041f\u0440\u043e\u0442\u0435\u0438\u043d\u0438 / Protein\n"
            "\u0421\u043e\u043b / Salt\n"
            "8g\n"
            "2g\n"
            "11g\n"
            "20\n"
            "1g"
        )
        self.assertEqual(parsed["calories"], 133.0)
        self.assertEqual(parsed["fat"], 8.0)
        self.assertEqual(parsed["carbs"], 11.0)
        self.assertEqual(parsed["protein"], 2.0)

    def test_nutrition_label_detection_rejects_random_app_screen(self):
        text = (
            "Today\n"
            "0 of 2200 kcal\n"
            "Protein 0g\n"
            "Carbs 0g\n"
            "Fat 0g\n"
            "Breakfast\n"
            "No foods logged yet."
        )
        self.assertFalse(is_probable_nutrition_label(text, parse_label_text(text)))

    def test_seed_library_replaces_old_prepared_seed_items_with_raw_ingredients(self):
        with app.app_context():
            db.session.add(FoodItem(
                client_id=None,
                name="Ajvar",
                brand="Regional Starter",
                source="seed",
                source_ref="ajvar",
                calories_per_100g=122,
                protein_per_100g=1.5,
                carbs_per_100g=8.7,
                fat_per_100g=8.8,
            ))
            db.session.commit()
            seed_reference_foods()

            self.assertIsNone(FoodItem.query.filter_by(source="seed", source_ref="ajvar").first())
            self.assertIsNotNone(FoodItem.query.filter_by(source="seed", source_ref="chicken-breast-raw").first())

    def test_capnutra_parser_reads_food_rows_and_paging_metadata(self):
        payload = (
            """<tr id="basic1" name="basic1"><td><img onclick="javascript:  detail('1','0000250'); "></td>"""
            """<td><strong>Apple, whole, raw&nbsp;&nbsp;</strong></td>"""
            """><td align="right">48&nbsp;&nbsp;kcal</td></tr>"""
            """<tr style="background-color:#FFFF99; " id="nut1"></tr>"""
            """<tr id="basic2" name="basic2"><td><img onclick="javascript:  detail('2','0000877'); "></td>"""
            """<td><strong>Cheese, cheddar&nbsp;&nbsp;</strong></td>"""
            """<td><div align="right">24.9</div></td></tr></table></div> || 1 || 27 ||"""
        )

        rows = parse_capnutra_food_rows(payload)

        self.assertEqual(parse_capnutra_total_pages(payload), 27)
        self.assertEqual(rows[0]["source_ref"], "0000250")
        self.assertEqual(rows[0]["name"], "Apple, whole, raw")
        self.assertEqual(rows[0]["value"], 48.0)
        self.assertEqual(rows[1]["value"], 24.9)

    def test_capnutra_import_upserts_shared_foods(self):
        rows = [{
            "source_ref": "0000250",
            "name": "Apple, whole, raw",
            "brand": "CAPNUTRA Serbian FCDB",
            "calories_per_100g": 48.3,
            "protein_per_100g": 0.2,
            "carbs_per_100g": 10,
            "fat_per_100g": 0.3,
        }]
        with app.app_context():
            stats = import_capnutra_foods(rows)
            self.assertEqual(stats["created"], 1)
            food = FoodItem.query.filter_by(source="capnutra", source_ref="0000250").first()
            self.assertIsNotNone(food)
            self.assertIsNone(food.client_id)
            self.assertEqual(food.name, "Apple, whole, raw")
            self.assertEqual(food.brand, "CAPNUTRA Serbian FCDB")
            self.assertEqual(food.serving_label, "100g")
            self.assertEqual(food.carbs_per_100g, 10)

            rows[0]["calories_per_100g"] = 49
            stats = import_capnutra_foods(rows)
            self.assertEqual(stats["updated"], 1)
            self.assertEqual(FoodItem.query.filter_by(source="capnutra").count(), 1)
            self.assertEqual(food.calories_per_100g, 49)

    def test_admin_can_trigger_capnutra_import_from_dashboard(self):
        self._create_user("admin", "pass123", role="admin")
        self._login("admin", "pass123")

        with patch("app.fetch_capnutra_food_library", return_value=[{
            "source_ref": "0000250",
            "name": "Apple, whole, raw",
            "brand": "CAPNUTRA Serbian FCDB",
            "calories_per_100g": 48.3,
            "protein_per_100g": 0.2,
            "carbs_per_100g": 10,
            "fat_per_100g": 0.3,
        }]):
            resp = self.client.post("/admin/import-capnutra", follow_redirects=True)

        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"CAPNUTRA import complete", resp.data)
        with app.app_context():
            self.assertIsNotNone(FoodItem.query.filter_by(source="capnutra", source_ref="0000250").first())

    def test_client_cannot_trigger_capnutra_import(self):
        client_id = self._create_client(name="Sara")
        self._create_user("sara_user", "pass123", role="client", client_id=client_id)
        self._login("sara_user", "pass123")

        resp = self.client.post("/admin/import-capnutra")

        self.assertEqual(resp.status_code, 403)

    def test_food_log_can_match_by_search_name_when_hidden_id_is_missing(self):
        client_id = self._create_client(name="Sara")
        self._create_user("sara_user", "pass123", role="client", client_id=client_id)
        with app.app_context():
            db.session.add(FoodItem(
                client_id=client_id,
                name="Chicken Breast",
                brand="Local",
                source="manual",
                calories_per_100g=165,
                protein_per_100g=31,
                carbs_per_100g=0,
                fat_per_100g=3.6,
            ))
            db.session.commit()

        self._login("sara_user", "pass123")
        resp = self.client.post(
            f"/client/{client_id}/nutrition/logs/add",
            data={
                "food_name": "Chicken Breast - Local",
                "meal_type": "lunch",
                "quantity_grams": "100",
                "logged_for": "2026-03-21",
            },
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Food logged", resp.data)

    def test_ajax_food_log_returns_serialized_summary(self):
        client_id = self._create_client(name="Mila")
        self._create_user("mila_user", "pass123", role="client", client_id=client_id)
        with app.app_context():
            db.session.add(FoodItem(
                client_id=client_id,
                name="Skyr",
                brand="Plain",
                source="manual",
                calories_per_100g=63,
                protein_per_100g=11,
                carbs_per_100g=3.8,
                fat_per_100g=0.2,
            ))
            db.session.commit()
            food_id = FoodItem.query.filter_by(client_id=client_id, name="Skyr").first().id

        self._login("mila_user", "pass123")
        resp = self.client.post(
            f"/client/{client_id}/nutrition/log-food-ajax",
            data={
                "food_id": str(food_id),
                "meal_type": "breakfast",
                "quantity_grams": "200",
                "logged_for": "2026-03-21",
                "note": "morning",
            },
        )

        self.assertEqual(resp.status_code, 200)
        payload = resp.get_json()
        self.assertTrue(payload["success"])
        meal = payload["nutrition_summary"]["meal_sections"][0]
        self.assertEqual(meal["label"], "Breakfast")
        self.assertEqual(meal["items"][0]["food_name"], "Skyr (Plain)")
        self.assertEqual(meal["items"][0]["note"], "morning")

    def test_custom_food_save_clears_label_draft_session(self):
        client_id = self._create_client(name="Elena")
        self._create_user("elena_user", "pass123", role="client", client_id=client_id)
        self._login("elena_user", "pass123")

        with self.client.session_transaction() as sess:
            sess[f"nutrition_label_draft_{client_id}"] = {
                "name": "Scanned Protein",
                "brand": "Draft Brand",
                "calories_per_100g": "99",
                "protein_per_100g": "12",
                "carbs_per_100g": "4",
                "fat_per_100g": "1",
            }

        resp = self.client.post(
            f"/client/{client_id}/nutrition/foods/add",
            data={
                "name": "Saved Protein",
                "brand": "Fresh Brand",
                "calories_per_100g": "120",
                "protein_per_100g": "20",
                "carbs_per_100g": "5",
                "fat_per_100g": "2",
                "nutrition_date": "2026-03-21",
            },
            follow_redirects=True,
        )

        self.assertEqual(resp.status_code, 200)
        with self.client.session_transaction() as sess:
            self.assertNotIn(f"nutrition_label_draft_{client_id}", sess)
        self.assertNotIn(b'value="Scanned Protein"', resp.data)

    def test_custom_food_can_save_and_log_in_one_submit(self):
        client_id = self._create_client(name="Nina")
        self._create_user("nina_user", "pass123", role="client", client_id=client_id)
        self._login("nina_user", "pass123")

        resp = self.client.post(
            f"/client/{client_id}/nutrition/foods/add",
            data={
                "name": "Scanned Bar",
                "brand": "Fast Fuel",
                "calories_per_100g": "200",
                "protein_per_100g": "20",
                "carbs_per_100g": "15",
                "fat_per_100g": "4",
                "nutrition_date": "2026-03-21",
                "save_action": "save_and_log",
                "log_meal_type": "snack",
                "log_quantity_grams": "50",
                "log_note": "after scan",
            },
            follow_redirects=True,
        )

        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Food saved and logged", resp.data)
        with app.app_context():
            food = FoodItem.query.filter_by(client_id=client_id, name="Scanned Bar").first()
            self.assertIsNotNone(food)
            log = FoodLogEntry.query.filter_by(client_id=client_id, food_id=food.id).first()
            self.assertIsNotNone(log)
            self.assertEqual(log.quantity_grams, 50.0)
            self.assertEqual(log.calories, 100.0)
            self.assertEqual(log.protein, 10.0)

    def test_client_can_add_own_goal(self):
        client_id = self._create_client(name="Goal Client")
        self._create_user("goal_user", "pass123", role="client", client_id=client_id)
        self._login("goal_user", "pass123")

        resp = self.client.post(
            f"/client/{client_id}/goals/add",
            data={"title": "Improve consistency"},
            follow_redirects=True,
        )

        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Goal added", resp.data)
        with app.app_context():
            goal = ClientGoal.query.filter_by(client_id=client_id, title="Improve consistency").first()
            self.assertIsNotNone(goal)

    @patch("app.label_scan_enabled", return_value=True)
    @patch("app.scan_label_file_text", return_value="Energy 99 kcal\nFat 2 g")
    def test_label_scan_populates_manual_draft_when_partial_data_is_found(self, _ocr_mock, _enabled_mock):
        client_id = self._create_client(name="Lena")
        self._create_user("lena_user", "pass123", role="client", client_id=client_id)
        self._login("lena_user", "pass123")

        resp = self.client.post(
            f"/client/{client_id}/nutrition/scan-label",
            data={
                "label_name": "Scanned Yogurt",
                "nutrition_date": "2026-03-21",
                "label_photo": (BytesIO(
                    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde"
                    b"\x00\x00\x00\x0cIDATx\x9cc\xf8\xff\xff?\x00\x05\xfe\x02\xfeA\xa5\x1d\xb6\x00\x00\x00\x00IEND\xaeB`\x82"
                ), "label.png"),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Review the custom food form below", resp.data)
        self.assertNotIn(b'value="Scanned Yogurt"', resp.data)
        self.assertIn(b"99.0", resp.data)

    @patch("app.label_scan_enabled", return_value=True)
    @patch("app.scan_label_file_text", return_value="Today\n0 of 2200 kcal\nProtein 0g\nCarbs 0g\nFat 0g\nBreakfast")
    def test_label_scan_ajax_rejects_non_label_image_and_opens_manual_form(self, _ocr_mock, _enabled_mock):
        client_id = self._create_client(name="Noa")
        self._create_user("noa_user", "pass123", role="client", client_id=client_id)
        self._login("noa_user", "pass123")

        resp = self.client.post(
            f"/client/{client_id}/nutrition/scan-label-ajax",
            data={
                "label_name": "",
                "nutrition_date": "2026-03-21",
                "label_photo": (BytesIO(
                    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde"
                    b"\x00\x00\x00\x0cIDATx\x9cc\xf8\xff\xff?\x00\x05\xfe\x02\xfeA\xa5\x1d\xb6\x00\x00\x00\x00IEND\xaeB`\x82"
                ), "screen.png"),
            },
            content_type="multipart/form-data",
        )

        self.assertEqual(resp.status_code, 200)
        payload = resp.get_json()
        self.assertTrue(payload["success"])
        self.assertFalse(payload["label_found"])
        self.assertIn("No nutrition label found", payload["message"])
        self.assertEqual(payload["draft"]["calories_per_100g"], "")
        self.assertEqual(payload["draft"]["protein_per_100g"], "")

    @patch("app.urlopen")
    def test_google_vision_ocr_is_used_when_api_key_is_configured(self, urlopen_mock):
        old_api_key = app.config.get("GOOGLE_VISION_API_KEY")
        old_hints = app.config.get("GOOGLE_VISION_LANGUAGE_HINTS")
        app.config["GOOGLE_VISION_API_KEY"] = "test-key"
        app.config["GOOGLE_VISION_LANGUAGE_HINTS"] = "en,mk,sq"
        response_ctx = Mock()
        response_ctx.__enter__ = Mock(return_value=Mock(read=Mock(return_value=(
            b'{"responses":[{"fullTextAnnotation":{"text":"Energy 123 kcal\\nProtein 8 g"}}]}'
        ))))
        response_ctx.__exit__ = Mock(return_value=None)
        urlopen_mock.return_value = response_ctx

        fd, image_path = tempfile.mkstemp(prefix="label_", suffix=".png")
        os.close(fd)
        try:
            with open(image_path, "wb") as fh:
                fh.write(b"fake-image")

            text = scan_label_file_text(image_path)
        finally:
            if os.path.exists(image_path):
                os.remove(image_path)
            app.config["GOOGLE_VISION_API_KEY"] = old_api_key
            app.config["GOOGLE_VISION_LANGUAGE_HINTS"] = old_hints

        self.assertIn("Energy 123 kcal", text)
        request = urlopen_mock.call_args.args[0]
        self.assertIn("vision.googleapis.com", request.full_url)
        self.assertIn("key=test-key", request.full_url)
        body = request.data.decode("utf-8")
        self.assertIn("DOCUMENT_TEXT_DETECTION", body)
        self.assertIn('"languageHints": ["en", "mk", "sq"]', body)

    def test_strength_csv_import_creates_entries_and_strength_tab_renders(self):
        client_id = self._create_client(name="Mila")
        self._create_user("admin", "admin123", role="admin")
        self._login("admin", "admin123")

        csv_body = (
            "Title,Date,Duration,Description,Notes,Exercise,Exercise Note,Superset id,Weight,Reps,RIR/RPE,Distance,Time,Set Type\n"
            "\"Arms\",\"2026-05-21 14:04:01\",\"01:00:00\",,,\"Triceps Pushdown\",,,77.000,10,,,,NORMAL_SET\n"
            "\"Arms\",\"2026-05-28 14:04:01\",\"01:00:00\",,,\"Triceps Pushdown\",,,82.000,10,,,,NORMAL_SET\n"
        ).encode("utf-8")

        resp = self.client.post(
            f"/client/{client_id}/strength/import",
            data={"strength_csv": (BytesIO(csv_body), "WorkoutData.csv")},
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Imported 2 strength sets from Lyfta", resp.data)
        self.assertIn(b"Progress poster", resp.data)
        self.assertIn(b"Triceps Pushdown", resp.data)
        self.assertIn(b"82.0 kg", resp.data)

        with app.app_context():
            entries = StrengthLogEntry.query.filter_by(client_id=client_id).order_by(StrengthLogEntry.logged_at.asc()).all()
            self.assertEqual(len(entries), 2)
            self.assertEqual(entries[-1].exercise, "Triceps Pushdown")
            self.assertEqual(entries[-1].weight, 82.0)

    def test_strength_import_accepts_hevy_workbook_named_csv(self):
        client_id = self._create_client(name="Vlado")
        self._create_user("admin", "admin123", role="admin")
        self._login("admin", "admin123")

        workbook = Workbook()
        sheet = workbook.active
        sheet.title = "in"
        sheet.append([
            "title", "start_time", "end_time", "description", "exercise_title",
            "superset_id", "exercise_notes", "set_index", "set_type",
            "weight_kg", "reps", "distance_km", "duration_seconds", "rpe",
        ])
        sheet.append([
            "UPPER A", "28 May 2026, 17:31", "28 May 2026, 18:51", None,
            "Bench Press (Barbell)", None, None, 0, "normal", 85, 6, None, None, None,
        ])
        sheet.append([
            "UPPER A", "28 May 2026, 17:31", "28 May 2026, 18:51", None,
            "Bench Press (Barbell)", None, None, 1, "normal", 80, 9, None, None, None,
        ])
        export_body = BytesIO()
        workbook.save(export_body)
        export_body.seek(0)

        resp = self.client.post(
            f"/client/{client_id}/strength/import",
            data={"strength_csv": (export_body, "vlado workout.csv")},
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Imported 2 strength sets from Hevy", resp.data)
        self.assertIn(b"Bench Press (Barbell)", resp.data)

        with app.app_context():
            entries = StrengthLogEntry.query.filter_by(client_id=client_id).order_by(StrengthLogEntry.id.asc()).all()
            self.assertEqual(len(entries), 2)
            self.assertEqual(entries[0].source, "hevy")
            self.assertEqual(entries[0].exercise, "Bench Press (Barbell)")
            self.assertEqual(entries[0].weight, 85.0)
            self.assertEqual(entries[0].reps, 6)

    def test_strength_poster_png_endpoint_returns_image(self):
        client_id = self._create_client(name="Poster Test")
        self._create_user("admin", "admin123", role="admin")
        self._login("admin", "admin123")

        with app.app_context():
            db.session.add(Measurement(client_id=client_id, weight=90.0, date=datetime(2026, 1, 1, 10, 0, 0)))
            db.session.add(Measurement(client_id=client_id, weight=85.0, date=datetime(2026, 5, 1, 10, 0, 0)))
            db.session.add(StrengthLogEntry(client_id=client_id, source="lyfta", workout_title="Push", logged_at=datetime(2026, 1, 5, 12, 0, 0), exercise="Triceps Pushdown", weight=70.0, reps=10))
            db.session.add(StrengthLogEntry(client_id=client_id, source="lyfta", workout_title="Push", logged_at=datetime(2026, 5, 5, 12, 0, 0), exercise="Triceps Pushdown", weight=82.0, reps=10))
            db.session.commit()

        resp = self.client.get(
            f"/client/{client_id}/strength/poster.png?strength_start=2026-01-01&strength_end=2026-05-31&poster_lifts=Triceps+Pushdown",
            follow_redirects=False,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.mimetype, "image/png")

    def test_admin_can_delete_client_with_related_data(self):
        client_id = self._create_client(name="Leaving")
        other_id = self._create_client(name="Staying")
        self._create_user("admin", "admin123", role="admin")
        user_id = self._create_user("leaving_user", "pass123", client_id=client_id)

        with app.app_context():
            payment = Payment(client_id=client_id, start_date=date(2026, 1, 1), months=1, amount_paid=5000)
            food = FoodItem(client_id=client_id, name="Own Food", calories_per_100g=100)
            db.session.add_all([payment, food])
            db.session.flush()
            db.session.add_all([
                Measurement(client_id=client_id, weight=80),
                SessionLog(client_id=client_id, note="s"),
                ClientNote(client_id=client_id, text="n"),
                FoodLogEntry(client_id=client_id, food_id=food.id, quantity_grams=100, food_name="Own Food"),
                PaymentReminderLog(client_id=client_id, payment_id=payment.id, reminder_key="7d"),
                WeightReminderLog(client_id=client_id),
                PushSubscription(user_id=user_id, client_id=client_id, endpoint="https://push/x", p256dh="k", auth="a"),
                BudgetDay(user_id=user_id, day=date(2026, 1, 2), spent=100),
                Measurement(client_id=other_id, weight=70),
            ])
            db.session.commit()

        self._login("admin", "admin123")
        resp = self.client.post(f"/delete/{client_id}", data={}, follow_redirects=False)

        self.assertEqual(resp.status_code, 302)
        with app.app_context():
            self.assertIsNone(db.session.get(Client, client_id))
            self.assertIsNone(db.session.get(User, user_id))
            self.assertEqual(Payment.query.count(), 0)
            self.assertEqual(FoodLogEntry.query.count(), 0)
            self.assertEqual(PushSubscription.query.count(), 0)
            self.assertEqual(BudgetDay.query.count(), 0)
            self.assertEqual(Measurement.query.filter_by(client_id=other_id).count(), 1)

    def test_admin_can_delete_payment_that_sent_reminders(self):
        client_id = self._create_client(name="Reminded")
        self._create_user("admin", "admin123", role="admin")
        with app.app_context():
            payment = Payment(client_id=client_id, start_date=date(2026, 1, 1), months=1, amount_paid=5000)
            db.session.add(payment)
            db.session.flush()
            db.session.add(PaymentReminderLog(client_id=client_id, payment_id=payment.id, reminder_key="7d"))
            db.session.commit()
            payment_id = payment.id

        self._login("admin", "admin123")
        resp = self.client.post(f"/client/{client_id}/payments/delete/{payment_id}", data={}, follow_redirects=False)

        self.assertEqual(resp.status_code, 302)
        with app.app_context():
            self.assertIsNone(db.session.get(Payment, payment_id))

    def test_deactivated_client_is_logged_out_of_existing_session(self):
        client_id = self._create_client(name="Paused")
        user_id = self._create_user("paused_user", "pass123", client_id=client_id)
        self._login("paused_user", "pass123")
        self.assertEqual(self.client.get(f"/client/{client_id}").status_code, 200)

        with app.app_context():
            db.session.get(User, user_id).role = "disabled"
            db.session.commit()

        resp = self.client.get(f"/client/{client_id}", follow_redirects=False)
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/login", resp.headers["Location"])

    def test_pending_password_change_blocks_other_client_posts(self):
        client_id = self._create_client(name="Fresh")
        user_id = self._create_user("fresh_user", "pass123", client_id=client_id)
        with app.app_context():
            db.session.get(User, user_id).must_change_password = True
            db.session.commit()
        self._login("fresh_user", "pass123")

        resp = self.client.post(f"/client/{client_id}/stats/add", data={"weight": "80"}, follow_redirects=False)
        self.assertEqual(resp.status_code, 302)
        with app.app_context():
            self.assertEqual(Measurement.query.count(), 0)

        resp = self.client.post(
            f"/client/{client_id}/change-password",
            data={"current_password": "pass123", "username": "fresh_user", "new_password": "newpass1", "confirm_password": "newpass1"},
            follow_redirects=False,
        )
        self.assertEqual(resp.status_code, 302)
        with app.app_context():
            self.assertFalse(db.session.get(User, user_id).must_change_password)

    def test_seed_admin_does_not_recreate_default_admin_after_rename(self):
        self._create_user("coach", "secret123", role="admin")
        with app.app_context():
            seed_admin()
            self.assertEqual(User.query.filter_by(role="admin").count(), 1)
            self.assertIsNone(User.query.filter_by(username="admin").first())

    def test_seed_admin_never_uses_hardcoded_default_password(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("ADMIN_DEFAULT_PASSWORD", None)
            with app.app_context():
                seed_admin()
                admin = User.query.filter_by(role="admin").one()
                self.assertFalse(check_password_hash(admin.password_hash, "admin123"))

    def _paused_client_with_plan(self, start, paused_on):
        client_id = self._create_client(name="Paula")
        self._create_user("admin", "admin123", role="admin")
        with app.app_context():
            db.session.add(Payment(client_id=client_id, start_date=start, months=1, amount_paid=5000))
            db.session.commit()
        self._login("admin", "admin123")
        resp = self.client.post(f"/client/{client_id}/membership/pause", data={"started_on": paused_on.isoformat()})
        self.assertEqual(resp.status_code, 302)
        return client_id

    def test_resume_adds_paused_days_to_due_date(self):
        today = local_today()
        start = today - timedelta(days=20)
        client_id = self._paused_client_with_plan(start, today - timedelta(days=10))
        with app.app_context():
            _spw, status = get_current_plan(client_id)
            self.assertTrue(status["paused"])
            original_due = payment_due_date(Payment.query.filter_by(client_id=client_id).one())
            # Frozen at the pause date, not counting down while paused.
            self.assertEqual(status["days_left"], (original_due - (today - timedelta(days=10))).days)

        resp = self.client.post(f"/client/{client_id}/membership/resume", data={"ended_on": today.isoformat()}, follow_redirects=True)
        self.assertIn(b"10 days added", resp.data)
        with app.app_context():
            payment = Payment.query.filter_by(client_id=client_id).one()
            self.assertEqual(payment_due_date(payment), original_due + timedelta(days=10))
            pause = MembershipPause.query.filter_by(client_id=client_id).one()
            self.assertEqual(pause.days_added, 10)
            _spw, status = get_current_plan(client_id)
            self.assertFalse(status["paused"])

    def test_cannot_pause_twice_or_without_payment(self):
        client_id = self._paused_client_with_plan(local_today(), local_today())
        resp = self.client.post(f"/client/{client_id}/membership/pause", data={}, follow_redirects=True)
        self.assertIn(b"already paused", resp.data)

        other_id = self._create_client(name="No Plan")
        resp = self.client.post(f"/client/{other_id}/membership/pause", data={}, follow_redirects=True)
        self.assertIn(b"Add a payment before pausing", resp.data)
        with app.app_context():
            self.assertEqual(MembershipPause.query.count(), 1)

    def test_paused_client_gets_no_payment_reminders(self):
        today = local_today()
        # A plan due in 3 days would normally trigger the 3-day reminder.
        client_id = self._paused_client_with_plan(add_months(today, -1) + timedelta(days=3), today)
        with app.app_context():
            user_id = User.query.filter_by(role="admin").one().id
            db.session.add(PushSubscription(user_id=user_id, client_id=client_id, endpoint="https://push/p", p256dh="k", auth="a"))
            db.session.commit()
            stats = send_due_payment_reminders(dry_run=True)
            self.assertEqual(stats["eligible"], 0)

    def test_client_cannot_pause_membership(self):
        client_id = self._create_client(name="Self")
        self._create_user("self_user", "pass123", client_id=client_id)
        self._login("self_user", "pass123")
        self.assertEqual(self.client.post(f"/client/{client_id}/membership/pause", data={}).status_code, 403)

    def test_coach_and_client_can_message_each_other(self):
        client_id = self._create_client(name="Chatty")
        self._create_user("admin", "admin123", role="admin")
        self._create_user("chatty", "pass123", client_id=client_id)
        ajax = {"X-Requested-With": "XMLHttpRequest"}

        self._login("admin", "admin123")
        resp = self.client.post(f"/messages/{client_id}/send", data={"body": "Hi <b>there</b>"}, headers=ajax)
        self.assertTrue(resp.get_json()["ok"])
        self.assertTrue(resp.get_json()["message"]["mine"])
        self.client.get("/logout")

        self._login("chatty", "pass123")
        page = self.client.get(f"/messages/{client_id}")
        self.assertIn(b"Hi &lt;b&gt;there&lt;/b&gt;", page.data)  # escaped, not rendered as HTML
        with app.app_context():
            self.assertIsNotNone(Message.query.one().read_at)  # opening the thread marks it read
        resp = self.client.post(f"/messages/{client_id}/send", data={"body": "Hello coach"}, headers=ajax)
        reply_id = resp.get_json()["message"]["id"]
        self.client.get("/logout")

        self._login("admin", "admin123")
        inbox = self.client.get("/messages")
        self.assertIn(b"Hello coach", inbox.data)
        polled = self.client.get(f"/messages/{client_id}/poll?after=0").get_json()
        self.assertEqual([m["id"] for m in polled["messages"]][-1], reply_id)
        self.assertFalse(polled["messages"][-1]["mine"])
        self.assertTrue(polled["seen_id"] > 0)  # the client read the coach's first message

    def test_unread_count_and_push_report(self):
        client_id = self._create_client(name="Badge")
        self._create_user("admin", "admin123", role="admin")
        self._create_user("badge_user", "pass123", client_id=client_id)
        ajax = {"X-Requested-With": "XMLHttpRequest"}

        self._login("admin", "admin123")
        sent = self.client.post(f"/messages/{client_id}/send", data={"body": "Ping"}, headers=ajax).get_json()
        # Tests have no VAPID keys, so the coach is told notifications aren't set up.
        self.assertEqual(sent["push"], {"configured": False, "devices": 0, "sent": 0, "error": None})
        self.client.get("/logout")

        self._login("badge_user", "pass123")
        self.assertEqual(self.client.get("/messages/unread").get_json()["unread"], 1)
        self.client.get(f"/messages/{client_id}")
        self.assertEqual(self.client.get("/messages/unread").get_json()["unread"], 0)

    def test_language_switch_sets_cookie_without_redirect(self):
        resp = self.client.get("/lang/mk?next=/login", headers={"X-Requested-With": "XMLHttpRequest"})
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.get_json()["ok"])
        self.assertIn("lang=mk", resp.headers.get("Set-Cookie", ""))
        self.assertIn("Најава".encode(), self.client.get("/login").data)
        # A plain link click still works as a redirect fallback, and never leaves the site.
        resp = self.client.get("/lang/en?next=//evil.example/x")
        self.assertEqual(resp.status_code, 302)
        self.assertFalse(resp.headers["Location"].startswith("//"))

    def test_brazilian_portuguese(self):
        self.client.get("/lang/pt", headers={"X-Requested-With": "XMLHttpRequest"})
        page = self.client.get("/login").data.decode()
        self.assertIn('lang="pt-BR"', page)
        self.assertIn("Entrar", page)
        self.assertIn("Manter conectado", page)

    def test_client_cannot_read_another_clients_messages(self):
        mine = self._create_client(name="Mine")
        other = self._create_client(name="Other")
        self._create_user("mine_user", "pass123", client_id=mine)
        self._login("mine_user", "pass123")
        self.assertEqual(self.client.get(f"/messages/{other}").status_code, 403)
        self.assertEqual(self.client.get(f"/messages/{other}/poll").status_code, 403)
        self.assertEqual(self.client.post(f"/messages/{other}/send", data={"body": "x"}).status_code, 403)
        # A client's inbox link goes straight to their own thread.
        self.assertTrue(self.client.get("/messages").headers["Location"].endswith(f"/messages/{mine}"))

    def test_empty_message_is_rejected(self):
        client_id = self._create_client(name="Quiet")
        self._create_user("admin", "admin123", role="admin")
        self._login("admin", "admin123")
        resp = self.client.post(f"/messages/{client_id}/send", data={"body": "   "}, headers={"X-Requested-With": "XMLHttpRequest"})
        self.assertEqual(resp.status_code, 400)
        with app.app_context():
            self.assertEqual(Message.query.count(), 0)

    def test_client_page_shows_activity_status(self):
        client_id = self._create_client(name="Seen Recently")
        user_id = self._create_user("seen_user", "pass123", client_id=client_id)
        self._create_user("admin", "admin123", role="admin")
        with app.app_context():
            db.session.get(User, user_id).last_seen_at = datetime.utcnow() - timedelta(hours=3)
            db.session.commit()
        self._login("admin", "admin123")
        self.assertIn(b"Active 3h ago", self.client.get(f"/client/{client_id}").data)

    def test_seed_food_prune_keeps_foods_that_were_logged(self):
        client_id = self._create_client(name="Logger")
        with app.app_context():
            retired = FoodItem(name="Retired Seed", source="seed", source_ref="retired-slug", calories_per_100g=50)
            db.session.add(retired)
            db.session.flush()
            db.session.add(FoodLogEntry(client_id=client_id, food_id=retired.id, quantity_grams=100, food_name="Retired Seed"))
            db.session.commit()
            seed_reference_foods()
            self.assertIsNotNone(FoodItem.query.filter_by(source_ref="retired-slug").first())

    def test_coach_can_enable_notifications_and_gets_client_messages(self):
        client_id = self._create_client(name="Pinger")
        self._create_user("admin", "admin123", role="admin")
        self._create_user("pinger_user", "pass123", client_id=client_id)
        keys = {"PUSH_VAPID_PUBLIC_KEY": "pub", "PUSH_VAPID_PRIVATE_KEY": "priv", "PUSH_VAPID_SUBJECT": "mailto:x@example.com"}
        sub = {"endpoint": "https://push.example/coach", "keys": {"p256dh": "p", "auth": "a"}}
        with patch.dict(app.config, keys), patch("app.send_push_subscription") as send:
            self._login("admin", "admin123")
            self.assertIn(b"Turn on notifications", self.client.get("/settings").data)
            resp = self.client.post("/push/subscribe", json=sub)
            self.assertEqual(resp.status_code, 200, resp.data)
            with app.app_context():
                saved = PushSubscription.query.filter_by(endpoint=sub["endpoint"]).one()
                self.assertIsNone(saved.client_id)
            self.client.get("/logout")

            self._login("pinger_user", "pass123")
            resp = self.client.post(f"/messages/{client_id}/send", data={"body": "Hi coach"}, headers={"X-Requested-With": "XMLHttpRequest"})
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(send.call_count, 1)
            subscription, payload = send.call_args.args
            self.assertEqual(subscription.endpoint, sub["endpoint"])
            self.assertEqual(payload["title"], "Pinger")
            self.assertEqual(payload["url"], f"/messages/{client_id}")

    def test_coach_can_edit_and_remove_library_foods(self):
        client_id = self._create_client(name="Eater")
        self._create_user("admin", "admin123", role="admin")
        with app.app_context():
            seed_reference_foods()
            food = FoodItem.query.filter_by(source="seed").first()
            food_id, slug = food.id, food.source_ref
            db.session.add(FoodLogEntry(client_id=client_id, food_id=food_id, quantity_grams=150, food_name=food.name,
                                        calories=99, logged_for=date(2026, 3, 21)))
            db.session.commit()

        self._login("admin", "admin123")
        resp = self.client.post(f"/client/{client_id}/nutrition/foods/{food_id}/edit", data={
            "name": "Coach Oats", "brand": "", "calories_per_100g": "380",
            "protein_per_100g": "13", "carbs_per_100g": "60", "fat_per_100g": "7",
        })
        self.assertEqual(resp.status_code, 302)
        with app.app_context():
            seed_reference_foods()  # runs on every profile load; must not undo the edit
            food = db.session.get(FoodItem, food_id)
            self.assertEqual((food.name, food.calories_per_100g, food.brand), ("Coach Oats", 380, None))
            # Past diary entries keep the amounts they were logged with.
            self.assertEqual(FoodLogEntry.query.filter_by(food_id=food_id).one().calories, 99)

        self.assertIn(b"Coach Oats", self.client.get(f"/client/{client_id}?tab=nutrition").data)
        self.client.post(f"/client/{client_id}/nutrition/foods/{food_id}/delete")
        with app.app_context():
            seed_reference_foods()
            self.assertEqual(FoodItem.query.filter_by(source="seed", source_ref=slug).count(), 1)
            self.assertIsNotNone(db.session.get(FoodItem, food_id).deleted_at)
            self.assertEqual(FoodLogEntry.query.filter_by(food_id=food_id).count(), 1)
        page = self.client.get(f"/client/{client_id}?tab=nutrition&nutrition_date=2026-03-21").data
        self.assertNotIn(f'data-id="{food_id}"'.encode(), page)
        self.assertIn(b"data-log-detail", page)  # the logged entry is still in the diary

    def test_client_can_only_edit_their_own_foods(self):
        client_id = self._create_client(name="Own")
        other_id = self._create_client(name="Other")
        self._create_user("own_user", "pass123", client_id=client_id)
        with app.app_context():
            shared = FoodItem(name="Shared Rice", calories_per_100g=130)
            mine = FoodItem(client_id=client_id, name="My Shake", calories_per_100g=90)
            theirs = FoodItem(client_id=other_id, name="Their Bar", calories_per_100g=400)
            db.session.add_all([shared, mine, theirs])
            db.session.commit()
            ids = (shared.id, mine.id, theirs.id)
        self._login("own_user", "pass123")
        data = {"name": "X", "calories_per_100g": "1", "protein_per_100g": "0", "carbs_per_100g": "0", "fat_per_100g": "0"}
        self.assertEqual(self.client.post(f"/client/{client_id}/nutrition/foods/{ids[0]}/edit", data=data).status_code, 403)
        self.assertEqual(self.client.post(f"/client/{client_id}/nutrition/foods/{ids[2]}/delete").status_code, 403)
        self.assertEqual(self.client.post(f"/client/{other_id}/nutrition/foods/{ids[2]}/delete").status_code, 403)
        self.assertEqual(self.client.post(f"/client/{client_id}/nutrition/foods/{ids[1]}/edit", data=data).status_code, 302)
        with app.app_context():
            self.assertEqual(db.session.get(FoodItem, ids[1]).name, "X")
            self.assertEqual(db.session.get(FoodItem, ids[0]).name, "Shared Rice")

    def test_logged_food_row_carries_its_macros(self):
        client_id = self._create_client(name="Details")
        self._create_user("details_user", "pass123", client_id=client_id)
        with app.app_context():
            food = FoodItem(client_id=client_id, name="Chicken", calories_per_100g=165, protein_per_100g=31, fat_per_100g=3.6)
            db.session.add(food)
            db.session.flush()
            db.session.add(FoodLogEntry(client_id=client_id, food_id=food.id, quantity_grams=200, food_name="Chicken",
                                        meal_type="lunch", calories=330, protein=62, carbs=0, fat=7.2,
                                        logged_for=date(2026, 3, 21)))
            db.session.commit()
        self._login("details_user", "pass123")
        page = self.client.get(f"/client/{client_id}?tab=nutrition&nutrition_date=2026-03-21").data.decode()
        self.assertIn('data-meal="lunch" data-name="Chicken" data-grams="200.0"', page)
        self.assertIn('data-kcal="330.0" data-protein="62.0" data-carbs="0.0" data-fat="7.2"', page)
        self.assertIn('id="foodDetailSheet"', page)

    def test_import_source_name_is_hidden(self):
        client_id = self._create_client(name="Hidden")
        self._create_user("hidden_user", "pass123", client_id=client_id)
        with app.app_context():
            food = FoodItem(name="Ajvar", brand="CAPNUTRA Serbian FCDB", source="capnutra", source_ref="x1", calories_per_100g=120)
            db.session.add(food)
            db.session.flush()
            db.session.add(FoodLogEntry(client_id=client_id, food_id=food.id, quantity_grams=50,
                                        food_name="Ajvar (CAPNUTRA Serbian FCDB)", logged_for=date(2026, 3, 21)))
            db.session.commit()
            food_id = food.id
        self._login("hidden_user", "pass123")
        page = self.client.get(f"/client/{client_id}?tab=nutrition&nutrition_date=2026-03-21").data.decode()
        self.assertIn("Ajvar", page)
        self.assertNotIn("CAPNUTRA Serbian FCDB", page)
        with app.app_context():
            seed_reference_foods()
        page = self.client.get(f"/client/{client_id}?tab=nutrition").data.decode()
        self.assertIn("Banana", page)
        self.assertNotIn("Shared Raw Ingredient", page)
        self.client.post(f"/client/{client_id}/nutrition/logs/add", data={
            "food_id": str(food_id), "meal_type": "lunch", "quantity_grams": "100", "logged_for": "2026-03-21"})
        with app.app_context():
            names = {e.food_name for e in FoodLogEntry.query.all()}
            self.assertIn("Ajvar", names)

    def test_meals_can_be_planned_one_day_ahead_only(self):
        client_id = self._create_client(name="Planner")
        self._create_user("planner_user", "pass123", client_id=client_id)
        with app.app_context():
            food = FoodItem(client_id=client_id, name="Oats", calories_per_100g=380)
            db.session.add(food)
            db.session.commit()
            food_id = food.id
        tomorrow = (local_today() + timedelta(days=1)).isoformat()
        later = (local_today() + timedelta(days=2)).isoformat()
        ajax = {"X-Requested-With": "XMLHttpRequest"}
        self._login("planner_user", "pass123")

        summary = self.client.get(f"/client/{client_id}/nutrition/day-summary-ajax?nutrition_date={tomorrow}", headers=ajax)
        self.assertEqual(summary.status_code, 200)
        self.assertEqual(summary.get_json()["date_label"], "Tomorrow")
        self.assertEqual(self.client.get(f"/client/{client_id}/nutrition/day-summary-ajax?nutrition_date={later}", headers=ajax).status_code, 400)

        ok = self.client.post(f"/client/{client_id}/nutrition/log-food-ajax", headers=ajax,
                              data={"food_id": str(food_id), "meal_type": "breakfast", "quantity_grams": "80", "logged_for": tomorrow})
        self.assertEqual(ok.status_code, 200)
        too_far = self.client.post(f"/client/{client_id}/nutrition/log-food-ajax", headers=ajax,
                                   data={"food_id": str(food_id), "meal_type": "breakfast", "quantity_grams": "80", "logged_for": later})
        self.assertEqual(too_far.status_code, 400)
        self.client.post(f"/client/{client_id}/nutrition/logs/add",
                         data={"food_id": str(food_id), "meal_type": "lunch", "quantity_grams": "80", "logged_for": later})
        with app.app_context():
            self.assertEqual([e.logged_for.isoformat() for e in FoodLogEntry.query.all()], [tomorrow])

        page = self.client.get(f"/client/{client_id}?tab=nutrition&nutrition_date={later}").data.decode()
        self.assertIn("Tomorrow", page)  # a date further ahead falls back to tomorrow
        self.assertIn('data-day-step="1" aria-label="Next day" disabled', page)

    def test_counts_use_singular_and_kcal_status_is_translated(self):
        client_id = self._create_client(name="Single")
        self._create_user("single_user", "pass123", client_id=client_id)
        with app.app_context():
            db.session.get(Client, client_id).daily_calorie_target = 2200
            db.session.add(SessionLog(client_id=client_id, date=datetime.utcnow()))
            db.session.add(ClientGoal(client_id=client_id, title="Run 5k"))
            db.session.commit()
        self._login("single_user", "pass123")
        page = self.client.get(f"/client/{client_id}").data.decode()
        self.assertIn("1 session logged · 1 active goal", page)
        self.client.get("/lang/mk", headers={"X-Requested-With": "XMLHttpRequest"})
        page = self.client.get(f"/client/{client_id}?tab=nutrition").data.decode()
        self.assertIn("уште 2,200 kcal", page)

    # ----- Barcode scanning (Open Food Facts) -----
    OFF_NUTELLA = {
        "status": 1,
        "product": {
            "code": "3017620422003",
            "product_name": "Nutella",
            "brands": "Ferrero, Nutella",
            "serving_quantity": "15",
            "serving_quantity_unit": "g",
            "nutriments": {"energy-kcal_100g": 539, "proteins_100g": 6.3, "carbohydrates_100g": 57.5, "fat_100g": 30.9},
        },
    }

    def _barcode_client(self):
        client_id = self._create_client(name="Scanner")
        self._create_user("scan_user", "pass123", client_id=client_id)
        self._login("scan_user", "pass123")
        return client_id

    def _scan(self, client_id, code):
        return self.client.post(f"/client/{client_id}/nutrition/barcode", data={"barcode": code}, headers={"X-Requested-With": "XMLHttpRequest"})

    def test_barcode_scan_imports_open_food_facts_product_once(self):
        client_id = self._barcode_client()
        with patch("app.http_get_json", return_value=self.OFF_NUTELLA) as off:
            data = self._scan(client_id, "3017620422003").get_json()
            self.assertEqual(data["status"], "found")
            self.assertEqual(data["food"]["name"], "Nutella - Ferrero")
            self.assertEqual(data["food"]["kcal"], 539)
            self.assertEqual(data["food"]["serving_grams"], 15)
            self.assertIn("User-Agent", off.call_args.kwargs["headers"])
            # Second scan comes from our own library, without calling Open Food Facts.
            again = self._scan(client_id, "3017620422003").get_json()
            self.assertEqual(off.call_count, 1)
        self.assertEqual(again["food"]["id"], data["food"]["id"])
        self.assertEqual(again["food"]["serving_grams"], 15)
        with app.app_context():
            food = FoodItem.query.filter_by(barcode="3017620422003").one()
            self.assertIsNone(food.client_id)
            self.assertEqual(food.source, "openfoodfacts")
        resp = self.client.post(f"/client/{client_id}/nutrition/log-food-ajax", data={"food_id": data["food"]["id"], "quantity_grams": "30", "meal_type": "breakfast"})
        self.assertTrue(resp.get_json()["success"])

    def test_unknown_barcode_opens_custom_food_and_next_scan_finds_it(self):
        client_id = self._barcode_client()
        not_found = HTTPError("https://world.openfoodfacts.org", 404, "Not Found", {}, None)
        with patch("app.http_get_json", side_effect=not_found) as off:
            data = self._scan(client_id, "5310000000017").get_json()
        self.assertEqual(data["status"], "missing")
        self.assertEqual(data["draft"], {"barcode": "5310000000017"})
        self.assertEqual(off.call_count, 1)
        self.client.post(f"/client/{client_id}/nutrition/foods/add", data={
            "name": "Local Ajvar", "barcode": "5310000000017", "calories_per_100g": "120",
            "protein_per_100g": "2", "carbs_per_100g": "10", "fat_per_100g": "8",
        })
        with patch("app.http_get_json") as off:
            data = self._scan(client_id, "5310000000017").get_json()
            off.assert_not_called()
        self.assertEqual(data["status"], "found")
        self.assertEqual(data["food"]["name"], "Local Ajvar")

    def test_barcode_product_without_nutrition_prefills_custom_food(self):
        client_id = self._barcode_client()
        product = {"status": 1, "product": {"code": "3800000000002", "product_name": "Biscuits", "brands": "Brand X", "nutriments": {"energy-kcal_100g": 450}}}
        with patch("app.http_get_json", return_value=product):
            data = self._scan(client_id, "3800000000002").get_json()
        self.assertEqual(data["status"], "missing")
        self.assertEqual(data["draft"]["name"], "Biscuits")
        self.assertEqual(data["draft"]["calories_per_100g"], 450)
        self.assertNotIn("protein_per_100g", data["draft"])
        with app.app_context():
            self.assertEqual(FoodItem.query.filter_by(barcode="3800000000002").count(), 0)

    def test_barcode_scan_survives_open_food_facts_being_down(self):
        client_id = self._barcode_client()
        with patch("app.http_get_json", side_effect=URLError("offline")):
            data = self._scan(client_id, "3017620422003").get_json()
        self.assertEqual(data["status"], "missing")
        self.assertEqual(data["draft"]["barcode"], "3017620422003")

    def test_barcode_scan_rejects_bad_codes_and_other_clients(self):
        client_id = self._barcode_client()
        other_id = self._create_client(name="Other")
        with patch("app.http_get_json") as off:
            self.assertEqual(self._scan(client_id, "12345").status_code, 400)
            self.assertEqual(self._scan(other_id, "3017620422003").status_code, 403)
            off.assert_not_called()

    def test_upc_barcode_matches_ean_stored_with_leading_zero(self):
        client_id = self._barcode_client()
        with app.app_context():
            db.session.add(FoodItem(name="Peanut Butter", source="openfoodfacts", barcode="0012345678905", calories_per_100g=588))
            db.session.commit()
        with patch("app.http_get_json") as off:
            data = self._scan(client_id, "012345678905").get_json()
            off.assert_not_called()
        self.assertEqual(data["food"]["name"], "Peanut Butter")

    def test_camera_is_allowed_for_the_barcode_scanner(self):
        resp = self.client.get("/login")
        self.assertIn("camera=(self)", resp.headers.get("Permissions-Policy", ""))

    # ----- Servings -----
    def _serving_client(self):
        client_id = self._create_client(name="Servings")
        self._create_user("serv_user", "pass123", client_id=client_id)
        self._login("serv_user", "pass123")
        return client_id

    def _add_food(self, client_id, **fields):
        data = {"calories_per_100g": "250", "protein_per_100g": "12", "carbs_per_100g": "15", "fat_per_100g": "15", "nutrition_date": "2026-03-21"}
        data.update(fields)
        self.client.post(f"/client/{client_id}/nutrition/foods/add", data=data)
        with app.app_context():
            food = FoodItem.query.filter_by(client_id=client_id, name=fields["name"]).first()
            return food.id if food else None

    def _log(self, client_id, food_id, amount, unit):
        return self.client.post(f"/client/{client_id}/nutrition/log-food-ajax", data={
            "food_id": str(food_id), "amount": amount, "unit": unit, "meal_type": "lunch", "logged_for": "2026-03-21",
        })

    def test_food_entered_per_serving_without_weight_is_logged_in_servings(self):
        client_id = self._serving_client()
        food_id = self._add_food(client_id, name="Sarma", nutrition_basis="serving", serving_label="1 sarma")
        with app.app_context():
            food = db.session.get(FoodItem, food_id)
            self.assertEqual((food.nutrition_basis, food.serving_label, food.serving_grams), ("serving", "sarma", None))

        resp = self._log(client_id, food_id, "2", "serving")
        self.assertTrue(resp.get_json()["success"], resp.data)
        with app.app_context():
            log = FoodLogEntry.query.filter_by(client_id=client_id).one()
            self.assertEqual((log.calories, log.protein, log.quantity_grams, log.amount, log.unit), (500, 24, None, 2, "sarma"))
            self.assertEqual(log.quantity_label, "2 × sarma")
        page = self.client.get(f"/client/{client_id}?tab=nutrition&nutrition_date=2026-03-21").get_data(as_text=True)
        self.assertIn("2 × sarma", page)
        self.assertIn("/ sarma", page)

        # Grams mean nothing for a food of unknown weight.
        resp = self._log(client_id, food_id, "200", "g")
        self.assertEqual(resp.status_code, 400)

    def test_food_per_serving_with_weight_can_be_logged_in_grams_too(self):
        client_id = self._serving_client()
        food_id = self._add_food(client_id, name="Burek", nutrition_basis="serving", serving_label="piece", serving_grams="200", calories_per_100g="500")
        self.assertTrue(self._log(client_id, food_id, "100", "g").get_json()["success"])
        self.assertTrue(self._log(client_id, food_id, "1.5", "serving").get_json()["success"])
        with app.app_context():
            grams_log, serving_log = FoodLogEntry.query.filter_by(client_id=client_id).order_by(FoodLogEntry.id).all()
            self.assertEqual((grams_log.calories, grams_log.quantity_grams, grams_log.unit), (250, 100, None))
            self.assertEqual((serving_log.calories, serving_log.quantity_grams), (750, 300))
            self.assertEqual(serving_log.quantity_label, "1.5 × piece (300 g)")

    def test_food_per_100g_with_serving_logs_servings_by_weight(self):
        client_id = self._serving_client()
        food_id = self._add_food(client_id, name="Protein bar", serving_label="bar", serving_grams="45", calories_per_100g="400")
        self.assertTrue(self._log(client_id, food_id, "2", "serving").get_json()["success"])
        with app.app_context():
            log = FoodLogEntry.query.filter_by(client_id=client_id).one()
            self.assertEqual((log.calories, log.quantity_grams, log.unit), (360, 90, "bar"))

    def test_serving_name_without_weight_needs_per_serving(self):
        client_id = self._serving_client()
        self.assertIsNone(self._add_food(client_id, name="Pita", serving_label="slice"))

    def test_save_and_log_custom_food_in_servings(self):
        client_id = self._serving_client()
        self._add_food(client_id, name="Tavche gravche", nutrition_basis="serving", serving_label="plate", calories_per_100g="420",
                       save_action="save_and_log", log_amount="1", log_unit="serving", log_meal_type="dinner")
        with app.app_context():
            log = FoodLogEntry.query.filter_by(client_id=client_id).one()
            self.assertEqual((log.calories, log.unit, log.meal_type), (420, "plate", "dinner"))

    def test_edit_food_switches_it_to_per_serving(self):
        client_id = self._serving_client()
        food_id = self._add_food(client_id, name="Ajvar")
        self.client.post(f"/client/{client_id}/nutrition/foods/{food_id}/edit", data={
            "name": "Ajvar", "nutrition_basis": "serving", "serving_label": "spoon", "serving_grams": "15",
            "calories_per_100g": "20", "protein_per_100g": "0.3", "carbs_per_100g": "2", "fat_per_100g": "1.2",
        })
        with app.app_context():
            food = db.session.get(FoodItem, food_id)
            self.assertEqual((food.nutrition_basis, food.serving_label, food.serving_grams, food.calories_per_100g), ("serving", "spoon", 15, 20))

    # ----- Label OCR (RapidOCR) -----
    def test_mixed_alphabet_words_are_unified_for_the_parser(self):
        from app import unify_word_scripts
        # OCR returned a Cyrillic К and о inside the Latin "Karbohidrate", and Latin a/c in "Маcти".
        self.assertEqual(unify_word_scripts("Кarbоhidrate 4.0g"), "Karbohidrate 4.0g")
        self.assertEqual(unify_word_scripts("Mаcти"), "Масти")
        self.assertEqual(unify_word_scripts("Протеини/Proteina 2,9g"), "Протеини/Proteina 2,9g")

    def test_tilted_label_rows_pair_names_with_their_values(self):
        from app import ocr_boxes_to_lines
        # Box positions OCR found on a yogurt cup photographed at an angle: the row names
        # slope upwards, the values sit in a straight column on the right.
        raw = [
            (1706, 467, 1810, 465, 31, "230kJ/54kcal"), (1191, 512, 1421, 488, 36, "Energija/Енергија/Energji"),
            (1779, 497, 1810, 497, 27, "0g"), (1196, 540, 1379, 521, 32, "Masti/Масти/Yndyre"),
            (1762, 550, 1810, 550, 36, "4.0g"), (1760, 581, 1806, 581, 32, "4.0g"),
            (1208, 592, 1643, 561, 33, "Ugljeni hidrati/Јаглени хидрати/Karbohidrate"),
            (1759, 609, 1803, 609, 33, "9.5g"), (1213, 615, 1564, 596, 35, "od kojih šećeri/од кои шеќери"),
            (1217, 642, 1466, 632, 35, "Proteini/Протеини/Proteina"), (1764, 643, 1797, 643, 21, "0,1g"),
            (1222, 668, 1340, 668, 32, "So/Сол/Kripë"),
        ]
        boxes = [[[x0, y0], [x1, y1], [x1, y1 + h], [x0, y0 + h]] for x0, y0, x1, y1, h, _ in raw]
        text = ocr_boxes_to_lines(boxes, [r[-1] for r in raw])
        self.assertIn("Proteini/Протеини/Proteina  9.5g", text)
        self.assertEqual(parse_label_text(text), {"calories": 54.0, "protein": 9.5, "carbs": 4.0, "fat": 0.0})

    def test_label_scan_prefers_rapidocr_and_falls_back_to_tesseract(self):
        import app as app_module
        with patch.object(app_module, "google_vision_enabled", return_value=False), \
             patch.object(app_module, "rapidocr_scan_enabled", return_value=True), \
             patch.object(app_module, "tesseract_scan_enabled", return_value=True), \
             patch.object(app_module, "scan_label_with_rapidocr", return_value="rapid text") as rapid, \
             patch.object(app_module, "scan_label_image_text", return_value="tesseract text") as tess, \
             patch.object(app_module.Image, "open") as image_open:
            image_open.return_value.__enter__.return_value = object()
            self.assertEqual(scan_label_file_text("label.jpg"), "rapid text")
            tess.assert_not_called()
            rapid.side_effect = RuntimeError("model failed")
            self.assertEqual(scan_label_file_text("label.jpg"), "tesseract text")

    def test_parse_label_text_reads_german_label(self):
        # OCR of a German almond drink label ("EiweiB" is how OCR reads Eiweiß).
        text = (
            "Durchschnittliche\nNährwerte  pro 100 ml\nEnergie  59 kJ\n14 kcal\nFett  1,2g\n"
            "davon gesättigte Fettsäuren  0,1g\nKohlenhydrate  <0,5g\ndavon Zucker  0g\nEiweiB  0,5g\nSalz  0,11g\n"
            "Lebensweg 1, D-59269 Beckum"
        )
        self.assertEqual(parse_label_text(text), {"calories": 14.0, "protein": 0.5, "carbs": 0.5, "fat": 1.2})
        self.assertTrue(is_probable_nutrition_label(text))

    # ----- Changing the amount of a logged food -----
    def _edit_log(self, client_id, log_id, **data):
        return self.client.post(f"/client/{client_id}/nutrition/logs/{log_id}/edit", data=data, headers={"X-Requested-With": "XMLHttpRequest"})

    def test_logged_servings_can_be_topped_up(self):
        client_id = self._serving_client()
        food_id = self._add_food(client_id, name="Rice cake", serving_label="rice cake", serving_grams="8", calories_per_100g="390",
                                 protein_per_100g="8", carbs_per_100g="80", fat_per_100g="3")
        self._log(client_id, food_id, "2", "serving")
        with app.app_context():
            log = FoodLogEntry.query.filter_by(client_id=client_id).one()
            self.assertEqual((log.calories, log.quantity_grams), (62.4, 16))
            log_id = log.id
        resp = self._edit_log(client_id, log_id, amount="4", unit="serving", meal_type="snack")
        data = resp.get_json()
        self.assertTrue(data["success"], resp.data)
        self.assertEqual(data["nutrition_summary"]["totals"]["calories"], 124.8)
        with app.app_context():
            log = db.session.get(FoodLogEntry, log_id)
            self.assertEqual((log.amount, log.calories, log.quantity_grams, log.meal_type), (4, 124.8, 32, "snack"))
            self.assertEqual(log.quantity_label, "4 × rice cake (32 g)")
            self.assertEqual(FoodLogEntry.query.filter_by(client_id=client_id).count(), 1)

    def test_editing_amount_scales_logged_values_not_later_library_edits(self):
        client_id = self._serving_client()
        food_id = self._add_food(client_id, name="Oats", calories_per_100g="380", protein_per_100g="13", carbs_per_100g="60", fat_per_100g="7")
        self._log(client_id, food_id, "50", "g")
        with app.app_context():
            log_id = FoodLogEntry.query.filter_by(client_id=client_id).one().id
            db.session.get(FoodItem, food_id).calories_per_100g = 999  # food changed in the library afterwards
            db.session.commit()
        self.assertTrue(self._edit_log(client_id, log_id, amount="75", unit="g").get_json()["success"])
        with app.app_context():
            log = db.session.get(FoodLogEntry, log_id)
            self.assertEqual((log.quantity_grams, log.calories, log.protein, log.amount, log.unit), (75, 285, 9.8, 75, None))

    def test_older_gram_entries_can_be_edited_and_switched_to_servings(self):
        client_id = self._serving_client()
        food_id = self._add_food(client_id, name="Bar", serving_label="bar", serving_grams="40", calories_per_100g="400",
                                 protein_per_100g="20", carbs_per_100g="40", fat_per_100g="15")
        with app.app_context():  # logged before servings existed: grams only, no amount/unit
            db.session.add(FoodLogEntry(client_id=client_id, food_id=food_id, quantity_grams=40, food_name="Bar", calories=160, protein=8, carbs=16, fat=6))
            db.session.commit()
            log_id = FoodLogEntry.query.filter_by(client_id=client_id).one().id
        self.assertTrue(self._edit_log(client_id, log_id, amount="80", unit="g").get_json()["success"])
        self.assertTrue(self._edit_log(client_id, log_id, amount="3", unit="serving").get_json()["success"])
        with app.app_context():
            log = db.session.get(FoodLogEntry, log_id)
            self.assertEqual((log.calories, log.quantity_grams, log.unit, log.amount), (480, 120, "bar", 3))

    def test_cannot_edit_another_clients_diary_entry(self):
        client_id = self._serving_client()
        other_id = self._create_client(name="Other")
        food_id = self._add_food(client_id, name="Apple pie")
        with app.app_context():
            db.session.add(FoodLogEntry(client_id=other_id, food_id=food_id, quantity_grams=100, food_name="Apple pie", calories=250))
            db.session.commit()
            other_log = FoodLogEntry.query.filter_by(client_id=other_id).one().id
        self.assertEqual(self._edit_log(other_id, other_log, amount="500", unit="g").status_code, 403)
        self.assertEqual(self._edit_log(client_id, other_log, amount="500", unit="g").status_code, 404)
        with app.app_context():
            self.assertEqual(db.session.get(FoodLogEntry, other_log).calories, 250)

    # ----- The coach's own nutrition and progress -----
    def _coach_with_client(self):
        client_id = self._create_client(name="Real Client")
        self._create_user("real_user", "pass123", client_id=client_id)
        self._create_user("coach", "pass123", role="admin")
        self._login("coach", "pass123")
        return client_id

    def test_coach_opens_own_nutrition_from_settings(self):
        self._coach_with_client()
        settings = self.client.get("/settings").data
        self.assertIn(b"My nutrition", settings)
        self.assertIn(b"/me/nutrition", settings)
        resp = self.client.get("/me/nutrition")
        self.assertEqual(resp.status_code, 302)
        with app.app_context():
            mine = Client.query.filter(Client.owner_user_id.isnot(None)).one()
            mine_id = mine.id
        self.assertIn(f"/client/{mine_id}?tab=nutrition", resp.headers["Location"])
        self.client.get("/me/progress")  # the same record, not a second one
        with app.app_context():
            self.assertEqual(Client.query.filter(Client.owner_user_id.isnot(None)).count(), 1)
        page = self.client.get(f"/client/{mine_id}?tab=nutrition").data
        self.assertIn(b"My nutrition", page)
        self.assertNotIn(b"Delete client", page)
        # Only nutrition and progress; other sections lead back to nutrition.
        self.assertIn("tab=nutrition", self.client.get(f"/client/{mine_id}?tab=payments").headers["Location"])
        self.assertEqual(self.client.get(f"/client/{mine_id}?tab=stats").status_code, 200)

    def test_coach_logs_own_food_and_sees_it_in_settings(self):
        self._coach_with_client()
        self.client.get("/me/nutrition")
        with app.app_context():
            mine_id = Client.query.filter(Client.owner_user_id.isnot(None)).one().id
            food = FoodItem(name="Oats", source="custom", calories_per_100g=380, protein_per_100g=13, carbs_per_100g=60, fat_per_100g=7)
            db.session.add(food); db.session.commit(); food_id = food.id
        resp = self.client.post(f"/client/{mine_id}/nutrition/log-food-ajax", data={
            "food_id": str(food_id), "amount": "100", "unit": "g", "meal_type": "breakfast", "logged_for": local_today().isoformat(),
        })
        self.assertTrue(resp.get_json()["success"], resp.data)
        self.assertIn(b"380 kcal", self.client.get("/settings").data)

    def test_coach_record_is_kept_out_of_client_lists(self):
        self._coach_with_client()
        self.client.get("/me/nutrition")
        mine_name = "Coach Own Record"
        with app.app_context():
            Client.query.filter(Client.owner_user_id.isnot(None)).one().name = mine_name
            db.session.commit()
        home = self.client.get("/").data.decode()
        self.assertIn("Real Client", home)
        self.assertNotIn(mine_name, home)
        self.assertNotIn(mine_name, self.client.get("/export/clients.csv").data.decode())
        self.assertNotIn(mine_name, self.client.get("/messages").data.decode())

    def test_clients_cannot_open_the_coach_record(self):
        self._coach_with_client()
        self.client.get("/me/nutrition")
        with app.app_context():
            mine_id = Client.query.filter(Client.owner_user_id.isnot(None)).one().id
        self.client.get("/logout")
        self._login("real_user", "pass123")
        self.assertEqual(self.client.get(f"/client/{mine_id}?tab=nutrition").status_code, 403)
        self.assertNotEqual(self.client.get("/me/nutrition").status_code, 200)
        with app.app_context():
            self.assertEqual(Client.query.filter(Client.owner_user_id.isnot(None)).count(), 1)

    # ----- Daily macro targets -----
    def _summary_for(self, client_id):
        resp = self.client.get(f"/client/{client_id}/nutrition/day-summary-ajax?nutrition_date={local_today().isoformat()}")
        return resp.get_json()["nutrition_summary"]

    def test_protein_target_is_two_grams_per_kg_of_body_weight(self):
        client_id = self._coach_with_client()
        with app.app_context():
            c = db.session.get(Client, client_id)
            c.daily_calorie_target = 2400
            db.session.add(Measurement(client_id=client_id, weight=79.6))
            db.session.commit()
        s = self._summary_for(client_id)
        self.assertEqual((s["goal"], s["protein_goal"], s["fat_goal"], s["carbs_goal"]), (2400, 159, 67, 290))
        with app.app_context():  # without a weigh-in, the old 35/40/25 split
            Measurement.query.delete(); db.session.commit()
        s = self._summary_for(client_id)
        self.assertEqual((s["protein_goal"], s["carbs_goal"], s["fat_goal"]), (210, 240, 67))

    def test_coach_sets_macro_grams_and_calories_follow(self):
        client_id = self._coach_with_client()
        self.client.post(f"/client/{client_id}/nutrition/macros", data={"protein": "180", "carbs": "250", "fat": "70"})
        with app.app_context():
            c = db.session.get(Client, client_id)
            self.assertEqual((c.protein_target_g, c.carbs_target_g, c.fat_target_g, c.daily_calorie_target), (180, 250, 70, 2350))
            db.session.add(Measurement(client_id=client_id, weight=100)); db.session.commit()  # a weigh-in doesn't override the coach
        s = self._summary_for(client_id)
        self.assertEqual((s["goal"], s["protein_goal"], s["carbs_goal"], s["fat_goal"]), (2350, 180, 250, 70))
        page = self.client.get(f"/client/{client_id}?tab=nutrition").data
        self.assertIn(b'data-ds-modal-open="macroSheet"', page)
        self.assertIn(b"Back to automatic", page)
        # Invalid grams change nothing.
        self.client.post(f"/client/{client_id}/nutrition/macros", data={"protein": "abc", "carbs": "250", "fat": "70"})
        self.client.post(f"/client/{client_id}/nutrition/macros", data={"protein": "9999", "carbs": "250", "fat": "70"})
        with app.app_context():
            self.assertEqual(db.session.get(Client, client_id).protein_target_g, 180)
        self.client.post(f"/client/{client_id}/nutrition/macros", data={"action": "auto"})
        s = self._summary_for(client_id)
        self.assertEqual((s["goal"], s["protein_goal"]), (2350, 200))  # calories kept, protein from 100 kg

    def test_clients_cannot_change_targets_the_coach_set(self):
        client_id = self._coach_with_client()
        self.client.post(f"/client/{client_id}/nutrition/macros", data={"protein": "150", "carbs": "200", "fat": "60"})
        self.client.get("/logout")
        self._login("real_user", "pass123")
        self.assertEqual(self.client.post(f"/client/{client_id}/nutrition/macros", data={"protein": "10", "carbs": "10", "fat": "10"}).status_code, 403)
        resp = self.client.post(f"/client/{client_id}/nutrition/update-target-ajax", data={"daily_calorie_target": "3000"})
        self.assertEqual(resp.status_code, 403)
        page = self.client.get(f"/client/{client_id}?tab=nutrition").data
        self.assertNotIn(b'id="macroSheet"', page)
        with app.app_context():
            c = db.session.get(Client, client_id)
            self.assertEqual((c.protein_target_g, c.daily_calorie_target), (150, 1940))

    def test_foods_export_lists_added_and_scanned_foods_only(self):
        client_id = self._coach_with_client()
        with app.app_context():
            db.session.add_all([
                FoodItem(name="Sarma", source="manual", client_id=client_id, nutrition_basis="serving", serving_label="sarma",
                         calories_per_100g=180, protein_per_100g=9, carbs_per_100g=12, fat_per_100g=10),
                FoodItem(name="Nutella", brand="Ferrero", source="openfoodfacts", barcode="3017620422003",
                         calories_per_100g=539, protein_per_100g=6.3, carbs_per_100g=57.5, fat_per_100g=30.9),
                FoodItem(name="Builtin Rice", source="seed", calories_per_100g=130),
                FoodItem(name="Capnutra Bread", source="capnutra", calories_per_100g=250),
                FoodItem(name="Removed Food", source="manual", calories_per_100g=100, deleted_at=datetime(2026, 1, 1)),
            ])
            db.session.commit()
        resp = self.client.get("/export/foods.csv")
        self.assertEqual(resp.status_code, 200)
        text = resp.data.decode("utf-8-sig")
        self.assertIn("kcal_from_macros", text.splitlines()[0])
        self.assertIn("Sarma,,manual,,client,per serving,sarma,,180.0,9.0,12.0,10.0,174", text)
        self.assertIn("Nutella,Ferrero,openfoodfacts,3017620422003,shared,per 100 g", text)
        for hidden in ("Builtin Rice", "Capnutra Bread", "Removed Food"):
            self.assertNotIn(hidden, text)
        self.assertIn(b"/export/foods.csv", self.client.get("/settings").data)
        self.client.get("/logout")
        self._login("real_user", "pass123")
        self.assertEqual(self.client.get("/export/foods.csv").status_code, 403)

    # ----- Chat: encryption at rest and view-once photos -----
    def _raw_bodies(self):
        with app.app_context():
            return [r[0] for r in db.session.execute(text("SELECT body FROM message ORDER BY id")).all()]

    def _jpeg(self, size=(3000, 2000)):
        from PIL import Image as PILImage
        buf = io.BytesIO()
        PILImage.new("RGB", size, (200, 120, 40)).save(buf, "JPEG", quality=95)
        buf.seek(0)
        return buf

    def test_chat_messages_are_stored_encrypted(self):
        client_id = self._coach_with_client()
        resp = self.client.post(f"/messages/{client_id}/send", data={"body": "Squat 3x5 today"}, headers={"X-Requested-With": "XMLHttpRequest"})
        self.assertTrue(resp.get_json()["ok"])
        raw = self._raw_bodies()[0]
        self.assertTrue(raw.startswith("enc1:"))
        self.assertNotIn("Squat", raw)
        with app.app_context():
            self.assertEqual(Message.query.one().body, "Squat 3x5 today")
        self.assertIn(b"Squat 3x5 today", self.client.get(f"/messages/{client_id}").data)

    def test_encrypt_chat_command_encrypts_old_messages_and_follows_a_new_key(self):
        client_id = self._coach_with_client()
        with app.app_context():
            db.session.execute(text("INSERT INTO message (client_id, sender_role, body, created_at) VALUES (:c, 'client', 'old plain text', :t)"),
                               {"c": client_id, "t": datetime(2026, 1, 1)})
            db.session.commit()
        runner = app.test_cli_runner()
        self.assertIn("1 message(s) encrypted", runner.invoke(args=["encrypt-chat"]).output)
        self.assertTrue(self._raw_bodies()[0].startswith("enc1:"))
        self.assertIn("0 message(s) encrypted", runner.invoke(args=["encrypt-chat"]).output)
        # Setting CHAT_ENCRYPTION_KEY later: old messages stay readable and move to the new key.
        before = self._raw_bodies()[0]
        with patch.dict(os.environ, {"CHAT_ENCRYPTION_KEY": "a-long-random-test-passphrase"}), patch.object(app_module, "_chat_keys", None):
            with app.app_context():
                self.assertEqual(Message.query.one().body, "old plain text")
            self.assertIn("1 message(s) encrypted", runner.invoke(args=["encrypt-chat"]).output)
            self.assertNotEqual(self._raw_bodies()[0], before)
            with app.app_context():
                self.assertEqual(Message.query.one().body, "old plain text")
        app_module._chat_keys = None

    def test_view_once_photo_is_deleted_after_opening(self):
        client_id = self._coach_with_client()
        self.client.get("/logout")
        self._login("real_user", "pass123")
        resp = self.client.post(f"/messages/{client_id}/photo", data={"photo": (self._jpeg(), "big.jpg")}, content_type="multipart/form-data")
        data = resp.get_json()
        self.assertTrue(data["ok"], resp.data)
        self.assertEqual((data["message"]["photo"], data["message"]["body"]), ("sent", ""))
        msg_id = data["message"]["id"]
        with app.app_context():
            stored = ChatPhoto.query.one().data
            self.assertFalse(stored.startswith(b"\xff\xd8"))  # encrypted, not a plain JPEG
        # The sender can't open their own view-once photo.
        self.assertEqual(self.client.post(f"/messages/{client_id}/photo/{msg_id}/open").status_code, 403)
        self.client.get("/logout")
        self._login("coach", "pass123")
        self.assertIn("📷".encode(), self.client.get("/messages").data)
        resp = self.client.post(f"/messages/{client_id}/photo/{msg_id}/open")
        image = resp.get_json()["image"]
        self.assertTrue(image.startswith("data:image/jpeg;base64,"))
        from PIL import Image as PILImage
        with PILImage.open(io.BytesIO(base64.b64decode(image.split(",", 1)[1]))) as img:
            self.assertEqual(max(img.size), 1600)
        with app.app_context():
            self.assertEqual(ChatPhoto.query.count(), 0)
            self.assertEqual(db.session.get(Message, msg_id).photo_state, "opened")
        again = self.client.post(f"/messages/{client_id}/photo/{msg_id}/open")
        self.assertEqual((again.status_code, again.get_json()["state"]), (410, "opened"))

    def test_unopened_photos_expire_after_seven_days(self):
        client_id = self._coach_with_client()
        msg_id = self.client.post(f"/messages/{client_id}/photo", data={"photo": (self._jpeg((800, 600)), "a.jpg")},
                                  content_type="multipart/form-data").get_json()["message"]["id"]
        with app.app_context():
            ChatPhoto.query.one().created_at = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=8)
            db.session.commit()
        self.client.get(f"/messages/{client_id}")
        with app.app_context():
            self.assertEqual(ChatPhoto.query.count(), 0)
            self.assertEqual(db.session.get(Message, msg_id).photo_state, "expired")
        poll = self.client.get(f"/messages/{client_id}/poll?after=0").get_json()
        self.assertEqual(poll["photo_states"], {str(msg_id): "expired"})

    def test_chat_photo_rejects_files_that_are_not_images(self):
        client_id = self._coach_with_client()
        resp = self.client.post(f"/messages/{client_id}/photo", data={"photo": (io.BytesIO(b"not an image"), "x.jpg")}, content_type="multipart/form-data")
        self.assertEqual(resp.status_code, 400)
        with app.app_context():
            self.assertEqual(Message.query.count(), 0)

    def test_deleting_a_client_removes_their_chat_photos(self):
        client_id = self._coach_with_client()
        self.client.post(f"/messages/{client_id}/photo", data={"photo": (self._jpeg((400, 300)), "a.jpg")}, content_type="multipart/form-data")
        self.client.post(f"/delete/{client_id}")
        with app.app_context():
            self.assertEqual((ChatPhoto.query.count(), Message.query.count()), (0, 0))

    # ----- A scanned label must not reopen the custom food form on every visit -----
    def test_leftover_label_draft_does_not_reopen_the_custom_food_form(self):
        client_id = self._coach_with_client()
        with self.client.session_transaction() as sess:
            sess[f"nutrition_label_draft_{client_id}"] = {"name": "Old scan", "ocr_text": "Energy 100 kcal", "calories_per_100g": "100"}
        page = self.client.get(f"/client/{client_id}?tab=nutrition").data.replace(b"\r\n", b"\n")
        # The page's last lines of script: nothing opens the custom food form on load.
        self.assertRegex(page, rb"filter\(\);\n\s*\n\s*\n\s*\}\)\(\);")
        self.client.get(f"/client/{client_id}?tab=nutrition")  # and it stays closed
        with self.client.session_transaction() as sess:
            self.assertNotIn(f"nutrition_label_draft_{client_id}", sess)

    @patch("app.label_scan_enabled", return_value=True)
    @patch("app.scan_label_file_text", return_value="Nutrition facts per 100 g\nEnergy 250 kcal\nProtein 10 g\nCarbohydrate 30 g\nFat 9 g")
    def test_in_app_label_scan_keeps_no_draft_in_the_session(self, _ocr_mock, _enabled_mock):
        client_id = self._coach_with_client()
        png = (b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde"
               b"\x00\x00\x00\x0cIDATx\x9cc\xf8\xff\xff?\x00\x05\xfe\x02\xfeA\xa5\x1d\xb6\x00\x00\x00\x00IEND\xaeB`\x82")
        resp = self.client.post(f"/client/{client_id}/nutrition/scan-label-ajax",
                                data={"nutrition_date": "2026-03-21", "label_photo": (BytesIO(png), "label.png")},
                                content_type="multipart/form-data")
        self.assertEqual(resp.get_json()["draft"]["calories_per_100g"], "250.0")
        with self.client.session_transaction() as sess:
            self.assertNotIn(f"nutrition_label_draft_{client_id}", sess)

    # ----- Units: ml, kitchen measures, pieces and slices -----
    def _food(self, client_id, name):
        with app.app_context():
            return FoodItem.query.filter_by(client_id=client_id, name=name).one()

    def _log_unit(self, client_id, food_id, amount, unit):
        return self.client.post(f"/client/{client_id}/nutrition/log-food-ajax", data={
            "food_id": str(food_id), "amount": amount, "unit": unit, "meal_type": "breakfast", "logged_for": "2026-03-21",
        }).get_json()

    def test_liquids_per_100_ml_log_in_ml_cups_and_spoons(self):
        client_id = self._serving_client()
        self._add_food(client_id, name="Milk 2%", nutrition_basis="100ml", calories_per_100g="50", protein_per_100g="3.4",
                       carbs_per_100g="4.8", fat_per_100g="2")
        milk = self._food(client_id, "Milk 2%")
        self.assertEqual((milk.nutrition_basis, milk.serving_label), ("100ml", None))
        self.assertTrue(self._log_unit(client_id, milk.id, "200", "ml")["success"])
        self.assertTrue(self._log_unit(client_id, milk.id, "1", "cup")["success"])
        self.assertTrue(self._log_unit(client_id, milk.id, "2", "tbsp")["success"])
        self.assertFalse(self._log_unit(client_id, milk.id, "100", "g")["success"])  # grams of a liquid: no
        with app.app_context():
            logs = FoodLogEntry.query.filter_by(client_id=client_id).order_by(FoodLogEntry.id).all()
            self.assertEqual([(l.quantity_label, l.calories) for l in logs],
                             [("200 ml", 100), ("1 × cup (240 ml)", 120), ("2 × tbsp (30 ml)", 15)])
            self.assertEqual([l.unit_kind for l in logs], ["ml", "cup", "tbsp"])

    def test_per_unit_foods_use_preset_units(self):
        client_id = self._serving_client()
        # A slice of cake: values per slice, weight unknown.
        self._add_food(client_id, name="Cake", nutrition_basis="serving", serving_unit="slice", calories_per_100g="320",
                       protein_per_100g="5", carbs_per_100g="40", fat_per_100g="15")
        # A brownie piece of 45 g: can also be logged in grams.
        self._add_food(client_id, name="Brownie", nutrition_basis="serving", serving_unit="piece", serving_grams="45",
                       calories_per_100g="190", protein_per_100g="3", carbs_per_100g="25", fat_per_100g="9")
        # Own word via "Other…".
        self._add_food(client_id, name="Sarma", nutrition_basis="serving", serving_unit="other", serving_label="sarma",
                       calories_per_100g="180", protein_per_100g="9", carbs_per_100g="12", fat_per_100g="10")
        cake, brownie, sarma = (self._food(client_id, n) for n in ("Cake", "Brownie", "Sarma"))
        self.assertEqual((cake.serving_label, brownie.serving_label, sarma.serving_label), ("slice", "piece", "sarma"))
        self._log_unit(client_id, cake.id, "2", "serving")
        self._log_unit(client_id, brownie.id, "90", "g")
        self._log_unit(client_id, sarma.id, "3", "serving")
        with app.app_context():
            logs = FoodLogEntry.query.filter_by(client_id=client_id).order_by(FoodLogEntry.id).all()
            self.assertEqual([(l.quantity_label, l.calories) for l in logs],
                             [("2 × slice", 640), ("90 g", 380), ("3 × sarma", 540)])
        page = self.client.get(f"/client/{client_id}?tab=nutrition&nutrition_date=2026-03-21").data.decode()
        self.assertIn("/ slice", page)
        self.assertIn('data-serving-key="piece"', page)

    def test_spoons_of_a_per_100_g_food_need_their_weight(self):
        client_id = self._serving_client()
        resp = self._add_food(client_id, name="Peanut butter", serving_unit="tbsp", calories_per_100g="600",
                              protein_per_100g="25", carbs_per_100g="20", fat_per_100g="50")
        with app.app_context():
            self.assertEqual(FoodItem.query.filter_by(name="Peanut butter").count(), 0)  # weight of one tbsp missing
        self._add_food(client_id, name="Peanut butter", serving_unit="tbsp", serving_grams="16", calories_per_100g="600",
                       protein_per_100g="25", carbs_per_100g="20", fat_per_100g="50")
        pb = self._food(client_id, "Peanut butter")
        self._log_unit(client_id, pb.id, "2", "serving")
        with app.app_context():
            log = FoodLogEntry.query.filter_by(client_id=client_id).one()
            self.assertEqual((log.quantity_label, log.calories, log.unit_kind), ("2 × tbsp (32 g)", 192, "serving"))
        # A cup of a per-100-ml food needs no size: 240 ml.
        self._add_food(client_id, name="Juice", nutrition_basis="100ml", serving_unit="cup", calories_per_100g="45",
                       protein_per_100g="0", carbs_per_100g="10", fat_per_100g="0")
        self.assertEqual(self._food(client_id, "Juice").serving_grams, 240)

    def test_editing_a_logged_drink_can_switch_from_ml_to_cups(self):
        client_id = self._serving_client()
        self._add_food(client_id, name="Kefir", nutrition_basis="100ml", calories_per_100g="40", protein_per_100g="3.4",
                       carbs_per_100g="4", fat_per_100g="1")
        kefir = self._food(client_id, "Kefir")
        self._log_unit(client_id, kefir.id, "100", "ml")
        with app.app_context():
            log_id = FoodLogEntry.query.filter_by(client_id=client_id).one().id
        resp = self._edit_log(client_id, log_id, amount="2", unit="cup")
        self.assertTrue(resp.get_json()["success"], resp.data)
        with app.app_context():
            log = db.session.get(FoodLogEntry, log_id)
            self.assertEqual((log.quantity_label, log.calories, log.unit_kind), ("2 × cup (480 ml)", 192, "cup"))

    # ----- Any food in any unit: "1 tbsp = 21 g", remembered per client -----
    def test_library_food_can_be_logged_in_spoons_and_the_size_is_remembered(self):
        client_id = self._serving_client()
        with app.app_context():
            agave = FoodItem(name="Agave syrup", source="capnutra", calories_per_100g=310, protein_per_100g=0, carbs_per_100g=76, fat_per_100g=0.5)
            db.session.add(agave); db.session.commit(); agave_id = agave.id
        log = lambda **d: self.client.post(f"/client/{client_id}/nutrition/log-food-ajax", data={
            "food_id": str(agave_id), "meal_type": "breakfast", "logged_for": "2026-03-21", **d}).get_json()
        self.assertFalse(log(amount="1", unit="tbsp")["success"])  # size not known yet
        self.assertTrue(log(amount="1", unit="tbsp", unit_size="21")["success"])
        self.assertTrue(log(amount="2", unit="tbsp")["success"])  # remembered
        self.assertTrue(log(amount="30", unit="ml", unit_size="1.4")["success"])
        with app.app_context():
            logs = FoodLogEntry.query.filter_by(client_id=client_id).order_by(FoodLogEntry.id).all()
            self.assertEqual([(l.quantity_label, l.calories, l.unit_kind) for l in logs],
                             [("1 × tbsp (21 g)", 65.1, "tbsp"), ("2 × tbsp (42 g)", 130.2, "tbsp"), ("30 ml (42 g)", 130.2, "ml")])
        page = self.client.get(f"/client/{client_id}?tab=nutrition").data.decode()
        self.assertIn(f'const unitSizes = {{"{agave_id}": {{', page)
        # Another client hasn't said how big their tablespoon is.
        other_id = self._create_client(name="Other")
        self.client.get("/logout")
        self._create_user("other_user", "pass123", client_id=other_id)
        self._login("other_user", "pass123")
        resp = self.client.post(f"/client/{other_id}/nutrition/log-food-ajax", data={
            "food_id": str(agave_id), "amount": "1", "unit": "tbsp", "meal_type": "breakfast", "logged_for": "2026-03-21"})
        self.assertEqual(resp.status_code, 400)

    def test_per_unit_food_without_weight_can_be_logged_in_grams_once_the_weight_is_given(self):
        client_id = self._serving_client()
        self._add_food(client_id, name="Cake", nutrition_basis="serving", serving_unit="slice", calories_per_100g="320",
                       protein_per_100g="5", carbs_per_100g="40", fat_per_100g="15")
        cake = self._food(client_id, "Cake")
        self.assertTrue(self._log_unit(client_id, cake.id, "1", "serving")["success"])
        with app.app_context():
            log_id = FoodLogEntry.query.filter_by(client_id=client_id).one().id
        resp = self.client.post(f"/client/{client_id}/nutrition/log-food-ajax", data={
            "food_id": str(cake.id), "amount": "160", "unit": "g", "unit_size": "80", "meal_type": "lunch", "logged_for": "2026-03-21"})
        self.assertTrue(resp.get_json()["success"], resp.data)
        with app.app_context():
            log = FoodLogEntry.query.filter_by(client_id=client_id).order_by(FoodLogEntry.id.desc()).first()
            self.assertEqual((log.quantity_label, log.calories), ("160 g", 640))
        # The first entry can now be switched to grams too (the weight is remembered).
        self.assertTrue(self._edit_log(client_id, log_id, amount="40", unit="g").get_json()["success"])
        with app.app_context():
            self.assertEqual(db.session.get(FoodLogEntry, log_id).calories, 160)

    def test_drink_can_be_logged_in_grams_and_pieces(self):
        client_id = self._serving_client()
        self._add_food(client_id, name="Yogurt drink", nutrition_basis="100ml", calories_per_100g="60", protein_per_100g="3",
                       carbs_per_100g="5", fat_per_100g="3")
        drink = self._food(client_id, "Yogurt drink")
        resp = self.client.post(f"/client/{client_id}/nutrition/log-food-ajax", data={
            "food_id": str(drink.id), "amount": "1", "unit": "piece", "unit_size": "330", "meal_type": "lunch", "logged_for": "2026-03-21"})
        self.assertTrue(resp.get_json()["success"], resp.data)
        resp = self.client.post(f"/client/{client_id}/nutrition/log-food-ajax", data={
            "food_id": str(drink.id), "amount": "100", "unit": "g", "unit_size": "0.97", "meal_type": "lunch", "logged_for": "2026-03-21"})
        self.assertTrue(resp.get_json()["success"], resp.data)
        with app.app_context():
            labels = [l.quantity_label for l in FoodLogEntry.query.filter_by(client_id=client_id).order_by(FoodLogEntry.id)]
            self.assertEqual(labels, ["1 × piece (330 ml)", "100 g (97 ml)"])

    def test_deleting_a_client_removes_their_remembered_unit_sizes(self):
        client_id = self._serving_client()
        with app.app_context():
            food = FoodItem(name="Honey", source="capnutra", calories_per_100g=304)
            db.session.add(food); db.session.commit(); food_id = food.id
        self._log_unit(client_id, food_id, "1", "tsp")  # no size: refused
        self.client.post(f"/client/{client_id}/nutrition/log-food-ajax", data={
            "food_id": str(food_id), "amount": "1", "unit": "tsp", "unit_size": "7", "meal_type": "lunch", "logged_for": "2026-03-21"})
        self.client.get("/logout")
        self._create_user("coach2", "pass123", role="admin")
        self._login("coach2", "pass123")
        self.client.post(f"/delete/{client_id}")
        with app.app_context():
            self.assertEqual(app_module.FoodUnitSize.query.count(), 0)

    # ----- Supplements: logged in pills, under the meals -----
    def _supp(self, client_id, path, **data):
        return self.client.post(f"/client/{client_id}/nutrition/supplements/{path}",
                                data={"logged_for": "2026-03-21", **data}).get_json()

    def test_supplements_are_seeded_and_logged_in_pills(self):
        client_id = self._serving_client()
        page = self.client.get(f"/client/{client_id}?tab=nutrition&nutrition_date=2026-03-21").data.decode()
        self.assertIn('id="nutriSupps"', page)
        with app.app_context():
            names = {s.name: s.id for s in app_module.Supplement.query.all()}
        for name in ("Creatine", "Vitamin D3", "Fish oil (Omega-3)", "Vitamin C", "Magnesium"):
            self.assertIn(name, names)
            self.assertIn(f'data-supp-pick="{names[name]}"', page)
        # Tapping twice tops up the same row: 2 pills.
        self._supp(client_id, "add", supplement_id=names["Creatine"])
        data = self._supp(client_id, "add", supplement_id=names["Creatine"])
        self.assertTrue(data["success"])
        self.assertEqual([(i["name"], i["pills"], i["label"]) for i in data["supplements"]["items"]], [("Creatine", 2, "2 pills")])
        log_id = data["supplements"]["items"][0]["id"]
        self.assertEqual(self._supp(client_id, f"{log_id}/pills", pills="1")["supplements"]["items"][0]["label"], "1 pill")
        self.assertEqual(self._supp(client_id, f"{log_id}/pills", pills="0")["supplements"]["items"], [])
        # No calories: the day's food totals are untouched.
        self._supp(client_id, "add", supplement_id=names["Fish oil (Omega-3)"], pills="3")
        summary = self.client.get(f"/client/{client_id}/nutrition/day-summary-ajax?nutrition_date=2026-03-21").get_json()
        self.assertEqual(summary["nutrition_summary"]["totals"]["calories"], 0)
        self.assertEqual(summary["supplements"]["items"][0]["pills"], 3)
        # Seeding again doesn't duplicate.
        self.client.get(f"/client/{client_id}?tab=nutrition")
        with app.app_context():
            self.assertEqual(app_module.Supplement.query.count(), len(app_module.COMMON_SUPPLEMENTS))

    def test_own_supplement_is_private_and_reused(self):
        client_id = self._serving_client()
        data = self._supp(client_id, "add", name="  Beet   root caps ")
        self.assertEqual(data["supplements"]["items"][0]["name"], "Beet root caps")
        self._supp(client_id, "add", name="beet root caps")  # same one, topped up
        self._supp(client_id, "add", name="creatine")  # matches the common one
        with app.app_context():
            own = app_module.Supplement.query.filter_by(client_id=client_id).all()
            self.assertEqual([s.name for s in own], ["Beet root caps"])
            own_id = own[0].id
        self.assertEqual([i["pills"] for i in self._supp(client_id, "add", name="")["supplements"]["items"]], [2, 1])
        other_id = self._create_client(name="Other")
        self.client.get("/logout")
        self._create_user("other_user", "pass123", client_id=other_id)
        self._login("other_user", "pass123")
        resp = self.client.post(f"/client/{other_id}/nutrition/supplements/add", data={"supplement_id": own_id})
        self.assertEqual(resp.status_code, 404)
        resp = self.client.post(f"/client/{client_id}/nutrition/supplements/add", data={"name": "Zinc"})
        self.assertEqual(resp.status_code, 403)
        page = self.client.get(f"/client/{other_id}?tab=nutrition").data.decode()
        self.assertNotIn("Beet root caps", page)

    def test_same_supplements_as_last_time(self):
        client_id = self._serving_client()
        self.client.get(f"/client/{client_id}?tab=nutrition")
        with app.app_context():
            ids = {s.name: s.id for s in app_module.Supplement.query.all()}
        self._supp(client_id, "add", supplement_id=ids["Vitamin D3"], logged_for="2026-03-18")
        self._supp(client_id, "add", supplement_id=ids["Magnesium"], pills="2", logged_for="2026-03-18")
        self.assertTrue(self._supp(client_id, "add", supplement_id=ids["Zinc"], logged_for="2026-03-17")["supplements"]["can_repeat"] is False)
        day = self.client.get(f"/client/{client_id}/nutrition/day-summary-ajax?nutrition_date=2026-03-21").get_json()["supplements"]
        self.assertEqual((day["items"], day["can_repeat"]), ([], True))
        data = self._supp(client_id, "repeat")
        self.assertEqual([(i["name"], i["pills"]) for i in data["supplements"]["items"]], [("Vitamin D3", 1), ("Magnesium", 2)])
        # Repeating again adds nothing twice.
        self.assertEqual(len(self._supp(client_id, "repeat")["supplements"]["items"]), 2)

    def test_deleting_a_client_removes_their_supplements(self):
        client_id = self._serving_client()
        self._supp(client_id, "add", name="My mix")
        self.client.get(f"/client/{client_id}?tab=nutrition")
        with app.app_context():
            zinc = app_module.Supplement.query.filter_by(source_ref="zinc").one().id
        self._supp(client_id, "add", supplement_id=zinc)
        self.client.get("/logout")
        self._create_user("coach3", "pass123", role="admin")
        self._login("coach3", "pass123")
        self.client.post(f"/delete/{client_id}")
        with app.app_context():
            self.assertEqual(app_module.SupplementLog.query.count(), 0)
            self.assertEqual(app_module.Supplement.query.filter(app_module.Supplement.client_id.isnot(None)).count(), 0)
            self.assertEqual(app_module.Supplement.query.count(), len(app_module.COMMON_SUPPLEMENTS))

    # ----- Custom foods are shared with every client -----
    def test_custom_food_is_shared_but_only_its_creator_and_coach_edit_it(self):
        a_id = self._serving_client()
        self._add_food(a_id, name="Sarma", nutrition_basis="serving", serving_unit="other", serving_label="sarma",
                       calories_per_100g="180", protein_per_100g="9", carbs_per_100g="12", fat_per_100g="10", barcode="5310000000001")
        sarma = self._food(a_id, "Sarma")
        self.client.get("/logout")
        b_id = self._create_client(name="Client B")
        self._create_user("b_user", "pass123", client_id=b_id)
        self._login("b_user", "pass123")
        page = self.client.get(f"/client/{b_id}?tab=nutrition").data.decode()
        self.assertIn(f'data-id="{sarma.id}"', page)
        self.assertNotIn(f'aria-label="Edit food: Sarma"', page)
        self.assertTrue(self._log_unit(b_id, sarma.id, "2", "serving")["success"])
        found = self.client.post(f"/client/{b_id}/nutrition/barcode", data={"barcode": "5310000000001"}).get_json()
        self.assertEqual((found.get("food") or {}).get("id"), sarma.id, found)
        resp = self.client.post(f"/client/{b_id}/nutrition/foods/{sarma.id}/edit", data={"name": "Hacked", "calories_per_100g": "1"})
        self.assertEqual(resp.status_code, 403)
        # The coach can fix it; deleting client A keeps the food and B's diary.
        self.client.get("/logout")
        self._create_user("coach4", "pass123", role="admin")
        self._login("coach4", "pass123")
        page = self.client.get(f"/client/{b_id}?tab=nutrition").data.decode()
        self.assertIn(f'aria-label="Edit food: Sarma"', page)
        self.client.post(f"/delete/{a_id}")
        with app.app_context():
            food = db.session.get(FoodItem, sarma.id)
            self.assertIsNotNone(food)
            self.assertIsNone(food.client_id)
            self.assertEqual(FoodLogEntry.query.filter_by(client_id=b_id).count(), 1)

    # ----- Exercise library (TalkToFit 3D exercises) -----

    def _with_storage(self, storage):
        previous = app.config["EXERCISE_STORAGE"]
        app.config["EXERCISE_STORAGE"] = storage
        self.addCleanup(app.config.__setitem__, "EXERCISE_STORAGE", previous)

    def test_exercise_catalog_is_complete(self):
        exercises = exercise_library.all_exercises()
        self.assertGreaterEqual(len(exercises), 680)
        self.assertEqual(len({e["id"] for e in exercises}), len(exercises))
        for e in exercises:
            self.assertIn(e["equipment"], exercise_library.EQUIPMENT, e["id"])
            self.assertIn(e["category"], exercise_library.CATEGORIES, e["id"])
            self.assertTrue(e["muscles"] and e["primary"], e["id"])
            for m in e["muscles"]:
                self.assertIn(m["name"], exercise_library.MUSCLES, e["id"])
            for sex in ("male", "female"):
                self.assertTrue(exercise_library.asset_path_ok(f"clips/{e['id']}-{sex}.bin"), e["id"])
        bench = exercise_library.get_exercise("barbell-bench-press")
        self.assertEqual((bench["equipment"], bench["category"]), ("barbell", "bench"))

    def test_exercise_pages_need_login(self):
        for path in ("/exercises", "/exercises/barbell-bench-press", "/exercise-data/skins/male.jpg", "/licenses"):
            resp = self.client.get(path, follow_redirects=False)
            self.assertEqual(resp.status_code, 302, path)
            self.assertIn("/login", resp.headers.get("Location", ""), path)

    def test_exercise_library_for_client_and_coach(self):
        client_id = self._create_client(name="Alice")
        self._create_user("alice_user", "pass123", role="client", client_id=client_id)
        self._create_user("coach", "pass123", role="admin")
        for username in ("alice_user", "coach"):
            self._login(username, "pass123")
            page = self.client.get("/exercises").data.decode()
            self.assertIn('"barbell-bench-press"', page)
            self.assertIn('href="/exercises"', page)  # the Train tab in the bottom bar
            self.assertIn("All equipment", page)
            self.client.get("/logout")

    def test_exercise_detail_page(self):
        self._with_storage(exercise_library.ExerciseStorage())
        client_id = self._create_client(name="Alice")
        self._create_user("alice_user", "pass123", role="client", client_id=client_id)
        self._login("alice_user", "pass123")

        page = self.client.get("/exercises/barbell-bench-press").data.decode()
        self.assertIn("Barbell Bench Press", page)
        self.assertIn("Muscles worked", page)
        self.assertIn("Form check", page)
        self.assertIn("Similar exercises", page)
        # No storage configured: the page says so and loads no 3D player.
        self.assertIn("3D models aren&#39;t set up yet.", page)
        self.assertNotIn("ttf-player.js", page)
        self.assertEqual(self.client.get("/exercises/not-an-exercise").status_code, 404)

        self.client.set_cookie("lang", "mk")
        page = self.client.get("/exercises/barbell-bench-press").data.decode()
        self.assertIn("Мускули што работат", page)
        self.assertIn("Шипка", page)

    def test_similar_exercises_share_the_main_muscle(self):
        bench = exercise_library.get_exercise("barbell-bench-press")
        with app.test_request_context():
            similar = app_module.similar_exercises(bench)
        self.assertTrue(similar)
        self.assertNotIn("barbell-bench-press", [s["id"] for s in similar])
        for s in similar:
            self.assertIn(bench["primary"][0], exercise_library.get_exercise(s["id"])["primary"])

    def test_exercise_assets_from_a_local_folder(self):
        data_dir = tempfile.mkdtemp(prefix="ttf_data_")
        self.addCleanup(shutil.rmtree, data_dir, True)
        os.makedirs(os.path.join(data_dir, "skins"))
        with open(os.path.join(data_dir, "skins", "male.jpg"), "wb") as fh:
            fh.write(b"\xff\xd8fake-jpeg")
        self._with_storage(exercise_library.ExerciseStorage(local_dir=data_dir))
        client_id = self._create_client(name="Alice")
        self._create_user("alice_user", "pass123", role="client", client_id=client_id)
        self._login("alice_user", "pass123")

        resp = self.client.get("/exercise-data/skins/male.jpg")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.data, b"\xff\xd8fake-jpeg")
        self.assertEqual(resp.mimetype, "image/jpeg")
        resp.close()
        # Only the player's own file names are served; nothing else in or next to the folder.
        for path in ("skins/female.jpg", "catalog.json", "skins/../skins/male.jpg", "clips/x.exe", "%2e%2e/app.py", ""):
            self.assertEqual(self.client.get(f"/exercise-data/{path}").status_code, 404, path)
        self.assertIn("ttf-player.js", self.client.get("/exercises/barbell-bench-press").data.decode())

    def test_exercise_assets_redirect_to_signed_bucket_urls(self):
        settings = exercise_library.s3_settings({
            "BUCKET": "exercise-data-abc",
            "ENDPOINT": "https://t3.storageapi.dev",
            "ACCESS_KEY_ID": "full-key",
            "SECRET_ACCESS_KEY": "full-secret",
            "READ_ONLY_ACCESS_KEY_ID": "read-key",
            "READ_ONLY_SECRET_ACCESS_KEY": "read-secret",
        })
        self.assertEqual(settings["key"], "read-key")  # the app only reads
        self._with_storage(exercise_library.ExerciseStorage(s3=settings))
        client_id = self._create_client(name="Alice")
        self._create_user("alice_user", "pass123", role="client", client_id=client_id)
        self._login("alice_user", "pass123")

        resp = self.client.get("/exercise-data/clips/barbell-bench-press-female.bin", follow_redirects=False)
        self.assertEqual(resp.status_code, 302)
        location = resp.headers["Location"]
        self.assertTrue(location.startswith("https://exercise-data-abc.t3.storageapi.dev/talktofit/v1/clips/barbell-bench-press-female.bin?"), location)
        self.assertIn("X-Amz-Signature=", location)
        self.assertIn("read-key", location)
        self.assertIn("max-age=", resp.headers.get("Cache-Control", ""))
        self.assertNotIn("no-store", resp.headers.get("Cache-Control", ""))
        # The same signed link is reused, so the browser's cache can keep the file.
        again = self.client.get("/exercise-data/clips/barbell-bench-press-female.bin", follow_redirects=False)
        self.assertEqual(again.headers["Location"], location)
        self.assertEqual(self.client.get("/exercise-data/clips/../../secret.bin").status_code, 404)

        # Pages ask under a tag of the bucket settings, so new settings mean new addresses and
        # no phone follows a redirect it kept from settings that were wrong.
        storage = app.config["EXERCISE_STORAGE"]
        tagged = self.client.get(f"/exercise-data/v/{storage.tag}/clips/barbell-bench-press-female.bin", follow_redirects=False)
        self.assertEqual(tagged.headers["Location"], location)
        self.assertEqual(self.client.get(f"/exercise-data/v/{storage.tag}/../secret.bin").status_code, 404)
        other = exercise_library.ExerciseStorage(s3=dict(settings, key="other-key"))
        self.assertNotEqual(other.tag, storage.tag)

        page = self.client.get("/exercises/barbell-bench-press")
        self.assertIn(f'/exercise-data/v/{storage.tag}/', page.data.decode())
        # The connection check is the coach's alone.
        self.assertEqual(self.client.get("/exercises/connection-check").status_code, 404)
        csp = page.headers.get("Content-Security-Policy", "")
        self.assertIn("connect-src 'self' https://exercise-data-abc.t3.storageapi.dev", csp)
        self.assertIn("img-src 'self' data: https://exercise-data-abc.t3.storageapi.dev", csp)

    def test_bucket_settings_never_mix_key_pairs(self):
        self.assertIsNone(exercise_library.s3_settings({"BUCKET": "b", "ENDPOINT": "e", "ACCESS_KEY_ID": "k"}))
        settings = exercise_library.s3_settings({
            "EXERCISE_S3_BUCKET": "b", "EXERCISE_S3_ENDPOINT": "t3.storageapi.dev",
            "EXERCISE_S3_ACCESS_KEY_ID": "k1", "SECRET_ACCESS_KEY": "s2",
            "ACCESS_KEY_ID": "k2", "EXERCISE_S3_PREFIX": "/ttf/v2/", "EXERCISE_S3_URL_STYLE": "path",
        })
        self.assertEqual((settings["key"], settings["secret"]), ("k2", "s2"))
        self.assertEqual(settings["endpoint"], "https://t3.storageapi.dev")
        self.assertEqual(settings["prefix"], "ttf/v2")
        self.assertEqual(exercise_library.ExerciseStorage(s3=settings).csp_origins()[0], "https://t3.storageapi.dev")

    def test_missing_bucket_settings_are_named(self):
        self.assertEqual(exercise_library.missing_s3_settings({}), [
            "EXERCISE_S3_BUCKET", "EXERCISE_S3_ENDPOINT", "EXERCISE_S3_ACCESS_KEY_ID", "EXERCISE_S3_SECRET_ACCESS_KEY"])
        # Railway's own bucket names, through a variable reference, are enough.
        self.assertEqual(exercise_library.missing_s3_settings({
            "BUCKET": "b", "ENDPOINT": "e", "ACCESS_KEY_ID": "k", "SECRET_ACCESS_KEY": "s"}), [])
        # A key from one pair and a secret from another don't make a pair.
        self.assertEqual(exercise_library.missing_s3_settings({
            "BUCKET": "b", "ENDPOINT": "e", "EXERCISE_S3_ACCESS_KEY_ID": "k", "SECRET_ACCESS_KEY": "s"}),
            ["EXERCISE_S3_ACCESS_KEY_ID + EXERCISE_S3_SECRET_ACCESS_KEY (same pair)"])

    def test_connection_check_explains_bucket_errors(self):
        from urllib.error import HTTPError as Err
        settings = exercise_library.s3_settings({"BUCKET": "b-1", "ENDPOINT": "t3.storageapi.dev",
                                                 "ACCESS_KEY_ID": "AKIDEXAMPLE", "SECRET_ACCESS_KEY": "s3cret"})
        storage = exercise_library.ExerciseStorage(s3=settings)
        body = b"<Error><Code>SignatureDoesNotMatch</Code></Error>"
        with patch("urllib.request.urlopen", side_effect=Err("u", 403, "Forbidden", {}, BytesIO(body))):
            result = storage.check()
        self.assertEqual((result["ok"], result["status"], result["code"]), (False, 403, "SignatureDoesNotMatch"))
        self.assertEqual(result["key_start"], "AKID")
        self.assertNotIn("s3cret", repr(result))

        self._with_storage(storage)
        self._create_user("coach", "pass123", role="admin")
        self._login("coach", "pass123")
        with patch("urllib.request.urlopen", side_effect=Err("u", 403, "Forbidden", {}, BytesIO(body))):
            page = self.client.get("/exercises/connection-check").data.decode()
        self.assertIn("The secret key doesn", page)
        self.assertNotIn("s3cret", page)

    def test_search_staples_are_all_in_the_catalog(self):
        # A renamed exercise would silently drop out of the "best match first" list.
        self.assertEqual(len(exercise_library.staple_ids()), len(exercise_library.STAPLES))
        self.assertIn("barbell-squat", exercise_library.staple_ids())

    def test_every_exercise_has_a_picture(self):
        folder = os.path.join(app_module.app.static_folder, "images", "exercises")
        missing = [e["id"] for e in exercise_library.all_exercises()
                   if not os.path.exists(os.path.join(folder, e["id"] + ".webp"))]
        self.assertEqual(missing, [])

    def test_licenses_page_lists_the_3d_licences(self):
        self._create_user("coach", "pass123", role="admin")
        self._login("coach", "pass123")
        page = self.client.get("/licenses").data.decode()
        self.assertIn("Mustafa Cihat Aykaş", page)
        self.assertIn("devteamdrew", page)
        self.assertIn("three.js authors", page)

    # ----- Training library: programs and routines -----

    def _save_routine(self, client_id, **body):
        body.setdefault("name", "Chest & Back A")
        body.setdefault("items", [{"id": "barbell-bench-press", "rest": 120, "note": "Pause",
                                   "sets": [{"kg": "60", "reps": "10", "type": "warmup"}, {"kg": "100", "reps": 6}]}])
        return self.client.post(f"/train/{client_id}/routines/save", json=body)

    def test_train_home_opens_your_own_library(self):
        client_id = self._create_client(name="Alice")
        self._create_user("alice_user", "pass123", role="client", client_id=client_id)
        self._login("alice_user", "pass123")
        resp = self.client.get("/train", follow_redirects=False)
        self.assertTrue(resp.headers["Location"].endswith(f"/train/{client_id}"))
        page = self.client.get(f"/train/{client_id}").data.decode()
        self.assertIn("Your library", page)
        self.assertIn("Create program", page)
        self.client.get("/logout")

        self._create_user("coach", "pass123", role="admin")
        self._login("coach", "pass123")
        resp = self.client.get("/train", follow_redirects=False)
        with app.app_context():
            me = Client.query.filter(Client.owner_user_id.isnot(None)).one()
        self.assertTrue(resp.headers["Location"].endswith(f"/train/{me.id}"))
        self.assertIn("Alice&#39;s library", self.client.get(f"/train/{client_id}").data.decode())

    def test_routine_save_validates_and_summarises(self):
        client_id = self._create_client(name="Alice")
        self._create_user("alice_user", "pass123", role="client", client_id=client_id)
        self._login("alice_user", "pass123")

        self.assertEqual(self._save_routine(client_id, name="  ").status_code, 400)
        self.assertEqual(self._save_routine(client_id, items=[]).status_code, 400)
        self.assertEqual(self._save_routine(client_id, items=[{"id": "not-real", "sets": [{}]}]).status_code, 400)
        self.assertEqual(self._save_routine(client_id, items=[{"id": "push-up", "sets": [{"kg": "lots"}]}]).status_code, 400)

        resp = self._save_routine(client_id)
        self.assertEqual(resp.status_code, 200, resp.get_json())
        url = resp.get_json()["url"]
        with app.app_context():
            routine = training.Routine.query.one()
            self.assertEqual(routine.created_by, "client")
            self.assertEqual(routine.items[0]["sets"], [{"kg": 60.0, "reps": 10, "type": "warmup"},
                                                        {"kg": 100.0, "reps": 6, "type": "normal"}])
        page = self.client.get(url).data.decode()
        self.assertIn("Barbell Bench Press", page)
        self.assertIn("2 sets • 6 - 10 reps • 60 - 100 kg", page)
        self.assertIn("~5 <small>", page)  # 2 sets x (2:00 rest + 1 min work) = 6 min, rounded to 5

    def test_clients_cannot_open_other_libraries_or_edit_coach_routines(self):
        alice = self._create_client(name="Alice")
        bob = self._create_client(name="Bob")
        self._create_user("alice_user", "pass123", role="client", client_id=alice)
        self._create_user("coach", "pass123", role="admin")
        self._login("coach", "pass123")
        self.client.post(f"/train/{alice}/programs", data={"name": "Coach split"})
        routine_url = self._save_routine(alice).get_json()["url"]
        routine_id = int(routine_url.rsplit("/", 1)[1])
        self.client.get("/logout")

        self._login("alice_user", "pass123")
        self.assertEqual(self.client.get(f"/train/{bob}").status_code, 403)
        self.assertEqual(self._save_routine(bob).status_code, 403)
        page = self.client.get(routine_url).data.decode()
        self.assertIn("From your coach", page)
        self.assertNotIn("Edit routine", page)
        self.assertEqual(self.client.get(f"{routine_url}/edit").status_code, 403)
        self.assertEqual(self._save_routine(alice, routine_id=routine_id, name="Mine now").status_code, 403)
        self.assertEqual(self.client.post(f"{routine_url}/delete").status_code, 403)
        # They can still make their own copy and change that.
        self.client.post(f"{routine_url}/duplicate")
        with app.app_context():
            copy = training.Routine.query.filter_by(created_by="client").one()
            self.assertEqual(copy.name, "Chest & Back A copy")
            copy_id = copy.id
        self.assertEqual(self._save_routine(alice, routine_id=copy_id, name="Mine now").status_code, 200)

    def test_coach_copies_programs_to_clients_and_client_delete_cleans_up(self):
        alice = self._create_client(name="Alice")
        bob = self._create_client(name="Bob")
        self._create_user("coach", "pass123", role="admin")
        self._login("coach", "pass123")
        self.client.post(f"/train/{alice}/programs", data={"name": "Dame split"})
        with app.app_context():
            program_id = training.TrainingProgram.query.one().id
        self._save_routine(alice, program_id=program_id, name="Legs")
        self._save_routine(alice, program_id=program_id, name="Arms")
        self.client.post(f"/train/{alice}/programs/{program_id}/copy", data={"target_id": bob})
        with app.app_context():
            copied = training.TrainingProgram.query.filter_by(client_id=bob).one()
            names = [r.name for r in training.Routine.query.filter_by(program_id=copied.id).order_by(training.Routine.position)]
            self.assertEqual(names, ["Legs", "Arms"])
        page = self.client.get(f"/train/{bob}/programs/{copied.id}").data.decode()
        self.assertIn("Legs", page)

        self.client.post(f"/delete/{alice}")
        with app.app_context():
            self.assertIsNone(db.session.get(Client, alice))
            self.assertEqual(training.Routine.query.filter_by(client_id=alice).count(), 0)
            self.assertEqual(training.TrainingProgram.query.filter_by(client_id=alice).count(), 0)
            self.assertEqual(training.Routine.query.filter_by(client_id=bob).count(), 2)

    # ----- Workouts: live logging, history, records -----

    def _start_workout(self, client_id, routine_id=None):
        data = {"routine_id": routine_id} if routine_id else {}
        resp = self.client.post(f"/train/{client_id}/workouts/start", data=data, follow_redirects=False)
        self.assertEqual(resp.status_code, 302)
        return resp.headers["Location"]

    def _finish(self, url, items, **body):
        return self.client.post(f"{url.split('?')[0]}/finish", json={"items": items, **body})

    def test_workout_from_routine_saves_history_and_records(self):
        client_id = self._create_client(name="Alice")
        self._create_user("alice_user", "pass123", role="client", client_id=client_id)
        self._login("alice_user", "pass123")
        routine_id = int(self._save_routine(client_id).get_json()["url"].rsplit("/", 1)[1])

        url = self._start_workout(client_id, routine_id)
        page = self.client.get(url).data.decode()
        self.assertIn("Chest &amp; Back A", page)
        self.assertIn("barbell-bench-press", page)
        # Only one workout at a time: starting again goes back to it.
        self.assertTrue(self._start_workout(client_id).startswith(url))
        self.assertIn("Workout in progress", self.client.get(f"/train/{client_id}").data.decode())
        self.assertIn("ui-livebar", self.client.get(f"/client/{client_id}").data.decode())

        # The draft is saved as you go; an older copy never overwrites a newer one.
        draft = {"items": [{"id": "barbell-bench-press", "rest": 120, "note": "", "sets": [
            {"kg": "60", "reps": "10", "type": "warmup", "done": True}]}], "saved": 2000}
        self.assertEqual(self.client.post(f"{url}/draft", json={"draft": draft}).status_code, 200)
        self.client.post(f"{url}/draft", json={"draft": {**draft, "items": [], "saved": 1000}})
        with app.app_context():
            workout = workouts.Workout.query.one()
            self.assertEqual(len(workout.draft["items"]), 1)

        self.assertEqual(self._finish(url, [{"id": "barbell-bench-press", "sets": [{"kg": 60, "reps": 10}]}]).status_code, 400)
        resp = self._finish(url, [{"id": "barbell-bench-press", "rest": 120, "note": "Felt strong", "sets": [
            {"kg": "60", "reps": "10", "type": "warmup", "done": True},
            {"kg": "100", "reps": "6", "type": "normal", "done": True},
            {"kg": "100", "reps": "5", "type": "normal", "done": False}]}], name="Push day", minutes=52)
        self.assertEqual(resp.status_code, 200, resp.get_json())
        summary = self.client.get(resp.get_json()["url"]).data.decode()
        self.assertIn("Workout complete!", summary)
        self.assertIn("1,200", summary)  # 60 x 10 + 100 x 6
        self.assertIn("52 min", summary)
        with app.app_context():
            workout = workouts.Workout.query.one()
            self.assertEqual((workout.name, workout.set_count, workout.record_count, workout.seconds), ("Push day", 2, 0, 52 * 60))
            self.assertIsNone(workout.draft)
        self.assertNotIn("ui-livebar", self.client.get(f"/client/{client_id}").data.decode())
        self.assertIn("Push day", self.client.get(f"/train/{client_id}/history").data.decode())

        # Next time: the previous sets show, and beating them earns records.
        url = self._start_workout(client_id, routine_id)
        info = self.client.get(f"/train/{client_id}/exercise-info?ids=barbell-bench-press").get_json()["info"]
        self.assertEqual(info["barbell-bench-press"]["prev"], [[60.0, 10, "warmup"], [100.0, 6, "normal"]])
        self.assertEqual(info["barbell-bench-press"]["best"]["weight"], 100.0)
        resp = self._finish(url, [{"id": "barbell-bench-press", "sets": [
            {"kg": "102.5", "reps": "5", "done": True},   # heavier, but its 1RM (119.6) is under 100 x 6 (120)
            {"kg": "105", "reps": "5", "done": True}]}])  # 105 x 1.1667 = 122.5 beats 100 x 1.2 = 120
        self.assertEqual(resp.status_code, 200)
        with app.app_context():
            sets = workouts.WorkoutSet.query.filter_by(workout_id=workouts.Workout.query.order_by(workouts.Workout.id.desc()).first().id).order_by(workouts.WorkoutSet.position).all()
            self.assertEqual([s.records for s in sets], ["weight", "weight,e1rm"])
            self.assertEqual(workouts.Workout.query.order_by(workouts.Workout.id.desc()).first().record_count, 2)
        summary = self.client.get(resp.get_json()["url"]).data.decode()
        self.assertIn("New records", summary)
        self.assertIn("Heaviest weight", summary)
        self.assertIn("105 kg", summary)

        # Today's sets differ from the routine, so it asks to update it; yes saves them.
        self.assertIn("Update Chest &amp; Back A?", summary)
        self.client.post(f"{resp.get_json()['url'].split('?')[0]}/update-routine")
        with app.app_context():
            routine = db.session.get(training.Routine, routine_id)
            self.assertEqual(routine.items[0]["sets"], [{"kg": 102.5, "reps": 5, "type": "normal"},
                                                        {"kg": 105.0, "reps": 5, "type": "normal"}])
        self.assertNotIn("Update Chest &amp; Back A?", self.client.get(resp.get_json()["url"]).data.decode())

        # The exercise page: history, progress and records, with medals ranking the workouts.
        page = self.client.get("/exercises/barbell-bench-press?tab=records").data.decode()
        self.assertIn("ui-medal--gold", page)
        self.assertIn("ui-medal--silver", page)
        self.assertNotIn("ui-medal--bronze", page)  # two workouts: one medal each per kind
        self.assertIn("122.5 kg", page)  # best 1RM
        self.assertIn("Push day", page)
        self.assertEqual(self.client.get(f"/exercises/barbell-bench-press?client={client_id + 1}").status_code, 404)

    # ----- Importing history from Lyfta and Hevy -----

    HEVY_HEADER = "title,start_time,end_time,description,exercise_title,superset_id,exercise_notes,set_index,set_type,weight_kg,reps,distance_km,duration_seconds,rpe\n"

    def _upload_export(self, client_id, body, filename="workouts.csv"):
        return self.client.post(f"/train/{client_id}/import", data={"export": (BytesIO(body), filename)},
                                content_type="multipart/form-data", follow_redirects=False)

    def _review_choices(self, review_url):
        import re
        page = self.client.get(review_url).data.decode()
        return page, dict(re.findall(r'name="(ex-\d+)" value="([^"]*)"', page))

    def test_import_hevy_history_review_records_and_reimport(self):
        client_id = self._create_client(name="Alice")
        self._create_user("alice_user", "pass123", role="client", client_id=client_id)
        self._login("alice_user", "pass123")
        self.assertIn("Import from Lyfta or Hevy", self.client.get(f"/train/{client_id}/history").data.decode())
        self.assertEqual(self.client.get(f"/train/{client_id}/import").status_code, 200)

        # Logged here first, today: the first bench press ever, so no record yet.
        url = self._start_workout(client_id)
        self._finish(url, [{"id": "barbell-bench-press", "sets": [{"kg": "110", "reps": "5", "type": "normal", "done": True}]}])
        with app.app_context():
            self.assertEqual(workouts.WorkoutSet.query.one().records, "")

        body = (self.HEVY_HEADER
                + '"Push","1 May 2026, 10:00","1 May 2026, 11:00","Easy day",Bench Press (Barbell),,,1,normal,80,5,,,\n'
                + '"Push","1 May 2026, 10:00","1 May 2026, 11:00","Easy day",Bench Press (Barbell),,,0,warmup,40,10,,,\n'
                + '"Push","1 May 2026, 10:00","1 May 2026, 11:00","Easy day",Plank,,,0,normal,,,,60,\n'
                + '"Push","1 May 2026, 10:00","1 May 2026, 11:00","Easy day",Mystery Contraption,,,0,normal,20,12,,,\n'
                + '"Push","8 May 2026, 10:00","8 May 2026, 11:15","",Bench Press (Barbell),,,0,normal,105,5,,,\n').encode()
        resp = self._upload_export(client_id, body)
        self.assertEqual(resp.status_code, 302, resp.data[:400])
        review_url = resp.headers["Location"]
        page, choices = self._review_choices(review_url)
        self.assertIn("Not found (1)", page)
        self.assertIn("Mystery Contraption", page)
        self.assertIn("Barbell Bench Press", page)
        self.assertIn("1 set has no reps", page)  # the plank
        self.assertEqual(sorted(choices.values()), ["", "barbell-bench-press"])

        resp = self.client.post(review_url, data=choices, follow_redirects=False)
        self.assertEqual(resp.status_code, 302)
        self.assertIn("Imported+2+workouts", resp.headers["Location"].replace("%20", "+"))
        with app.app_context():
            imported = workouts.Workout.query.filter(workouts.Workout.source == "hevy").order_by(workouts.Workout.started_at).all()
            self.assertEqual([w.set_count for w in imported], [2, 1])
            self.assertEqual(imported[0].seconds, 3600)
            self.assertEqual(imported[0].note, "Easy day")
            self.assertEqual(imported[0].volume, 800.0)  # 40 x 10 + 80 x 5
            first_sets = workouts.WorkoutSet.query.filter_by(workout_id=imported[0].id).order_by(workouts.WorkoutSet.position).all()
            self.assertEqual([(s.set_type, s.kg) for s in first_sets], [("warmup", 40.0), ("normal", 80.0)])  # by set_index
            # Records over the whole history in date order: May 8 beats May 1, and today's 110 now
            # beats May 8, so the workout logged here earns its records after all.
            by_date = {w.id: w for w in workouts.Workout.query.all()}
            sets = workouts.WorkoutSet.query.filter(workouts.WorkoutSet.set_type != "warmup").all()
            records = sorted((by_date[s.workout_id].started_at, s.kg, s.records) for s in sets)
            self.assertEqual([(kg, r) for _, kg, r in records], [(80.0, ""), (105.0, "weight,e1rm,volume"), (110.0, "weight,e1rm,volume")])
            self.assertEqual(workouts.Workout.query.filter_by(source=None).one().record_count, 3)
            self.assertEqual(workout_import.WorkoutImport.query.count(), 0)
            self.assertEqual(workout_import.ExerciseAlias.query.count(), 0)  # clients' picks aren't remembered
        info = self.client.get(f"/train/{client_id}/exercise-info?ids=barbell-bench-press").get_json()["info"]
        self.assertEqual(info["barbell-bench-press"]["prev"], [[110.0, 5, "normal"]])  # the latest by date
        self.assertIn("From Hevy", self.client.get(f"/train/{client_id}/history").data.decode())
        with app.app_context():
            imported_id = workouts.Workout.query.filter_by(source="hevy").first().id
        page = self.client.get(f"/train/{client_id}/workouts/{imported_id}")
        self.assertEqual(page.status_code, 200)
        self.assertIn("Barbell Bench Press", page.data.decode())
        tabs = self.client.get(f"/exercises/barbell-bench-press?client={client_id}").data.decode()
        self.assertIn("105", tabs)  # the imported May 8 set shows in its history and records

        # The same export again adds nothing.
        review_url = self._upload_export(client_id, body).headers["Location"]
        page, choices = self._review_choices(review_url)
        self.assertIn("Everything in this file is already in History.", page)
        resp = self.client.post(review_url, data=choices, follow_redirects=True)
        self.assertIn("Nothing new to import.", resp.data.decode())
        with app.app_context():
            self.assertEqual(workouts.Workout.query.count(), 3)

        # Removing the imported history keeps what was logged here, and its records go back.
        self.client.post(f"/train/{client_id}/import/remove")
        with app.app_context():
            self.assertEqual(workouts.Workout.query.count(), 1)
            self.assertEqual(workouts.WorkoutSet.query.one().records, "")

    def test_import_lyfta_workbook_and_remembered_names(self):
        alice = self._create_client(name="Alice")
        bob = self._create_client(name="Bob")
        self._create_user("admin", "admin123", role="admin")
        self._login("admin", "admin123")
        workbook = Workbook()
        sheet = workbook.active
        sheet.append(["Title", "Date", "Duration", "Description", "Notes", "Exercise", "Exercise Note", "Superset id",
                      "Weight", "Reps", "RIR/RPE", "Distance", "Time", "Set Type"])
        sheet.append(["Legs", "2026-06-02 18:00:00", "01:10:00", None, None, "Squat (Barbell)", "Deep", None, 60, 8, None, None, None, "WARMUP_SET"])
        sheet.append(["Legs", "2026-06-02 18:00:00", "01:10:00", None, None, "Squat (Barbell)", "Deep", None, 120, 5, None, None, None, "NORMAL_SET"])
        sheet.append(["Legs", "2026-06-02 18:00:00", "01:10:00", None, None, "Gym Special Pushdown", None, None, 30, 12, None, None, None, "DROP_SET"])
        buf = BytesIO()
        workbook.save(buf)
        review_url = self._upload_export(alice, buf.getvalue(), "lyfta.xlsx").headers["Location"]
        page, choices = self._review_choices(review_url)
        self.assertIn("Lyfta", page)
        rope = next(e["id"] for e in exercise_library.all_exercises() if e["name"] == "Cable Rope Pushdown")
        missing = next(k for k, v in choices.items() if v == "")
        choices[missing] = rope  # the coach picks it by hand
        self.client.post(review_url, data=choices)
        with app.app_context():
            w = workouts.Workout.query.one()
            self.assertEqual((w.source, w.logged_by, w.seconds, w.name), ("lyfta", "coach", 4200, "Legs"))
            self.assertEqual([e["id"] for e in w.exercises], ["barbell-squat", rope])
            self.assertEqual(w.exercises[0]["note"], "Deep")
            self.assertEqual(sorted(s.set_type for s in workouts.WorkoutSet.query.all()), ["drop", "normal", "warmup"])
            self.assertEqual(workout_import.ExerciseAlias.query.one().exercise_id, rope)

        # The coach's pick is remembered for the next client's import.
        review_url = self._upload_export(bob, buf.getvalue(), "lyfta.xlsx").headers["Location"]
        page, choices = self._review_choices(review_url)
        self.assertNotIn("Not found", page)
        self.assertIn(rope, choices.values())

        # Deleting a client takes the waiting import with it.
        with app.app_context():
            self.assertEqual(workout_import.WorkoutImport.query.filter_by(client_id=bob).count(), 1)
            training.delete_client_training(bob)
            db.session.commit()
            self.assertEqual(workout_import.WorkoutImport.query.filter_by(client_id=bob).count(), 0)

    def test_import_rejects_other_files_and_other_clients(self):
        alice = self._create_client(name="Alice")
        bob = self._create_client(name="Bob")
        self._create_user("alice_user", "pass123", role="client", client_id=alice)
        self._create_user("bob_user", "pass123", role="client", client_id=bob)
        self._login("alice_user", "pass123")
        resp = self.client.post(f"/train/{alice}/import", data={"export": (BytesIO(b"name,calories\nApple,52\n"), "food.csv")},
                                content_type="multipart/form-data")
        self.assertIn("doesn&#39;t look like a Lyfta or Hevy export", resp.data.decode())
        body = (self.HEVY_HEADER + '"Pull","3 Jun 2026, 09:00","3 Jun 2026, 10:00","",Pull Up,,,0,normal,,8,,,\n').encode()
        review_url = self._upload_export(alice, body).headers["Location"]

        self.client.get("/logout")
        self._login("bob_user", "pass123")
        self.assertEqual(self.client.get(f"/train/{alice}/import").status_code, 403)
        self.assertEqual(self.client.get(review_url).status_code, 403)
        self.assertEqual(self.client.post(f"/train/{alice}/import/remove").status_code, 403)
        import_id = review_url.rstrip("/").rsplit("/", 1)[1]
        self.assertEqual(self.client.get(f"/train/{bob}/import/{import_id}").status_code, 404)

    def test_import_name_matching(self):
        with app.app_context():
            matcher = workout_import.Matcher()
            names = {e["name"] for e in exercise_library.all_exercises()}
            self.assertEqual([v for v in workout_import.SYNONYMS.values() if v not in names], [])
            for raw, expected in [
                ("Bench Press (Barbell)", "Barbell Bench Press"), ("Squat (Barbell)", "Barbell Squat"),
                ("Lat Pulldown (Cable)", "Lat Pulldown"), ("Bicep Curl (Dumbbell)", "Dumbbell Curl"),
                ("Triceps Rope Pushdown", "Cable Rope Pushdown"), ("Pull Up", "Pull Ups"),
                ("Seated Leg Curl (Machine)", "Seated Leg Curl"), ("Lever Leg Extension", "Machine Leg Extension"),
                ("DB Incline Bench Press", "Dumbbell Incline Bench Press"), ("Decline Bench Press (Barbell)", "Decline Barbell Bench Press"),
            ]:
                exercise_id, how = matcher.match(raw)
                self.assertEqual((matcher.by_id[exercise_id]["name"], how), (expected, "sure"), raw)
            self.assertEqual(matcher.match("Hip Thrust (Smith Machine)")[1], "check")  # right movement, other equipment
            self.assertEqual(matcher.match("Totally Unknown Thing"), (None, "missing"))

    def test_stats_muscles_streak_and_medals(self):
        # Every catalog muscle has a place on the map.
        drawn = set(train_stats.FRONT) | set(train_stats.BACK)
        self.assertEqual(set(exercise_library.MUSCLES) - drawn, set())
        # Weeks in a row, counted back from this week; a week not over yet doesn't break it.
        wed = date(2026, 12, 30)
        self.assertEqual(train_stats.week_streak([date(2026, 12, 21), date(2026, 12, 14)], wed), 2)
        self.assertEqual(train_stats.week_streak([date(2026, 12, 28), date(2026, 12, 21), date(2026, 12, 7)], wed), 2)
        self.assertEqual(train_stats.week_streak([date(2026, 12, 7)], wed), 0)
        # Chart buckets: days, weeks from Monday, months.
        self.assertEqual(len(train_stats.buckets(7, wed, None)), 7)
        weeks = train_stats.buckets(30, wed, None)
        self.assertEqual((len(weeks), weeks[-1][0]), (5, date(2026, 12, 28)))
        months = train_stats.buckets(365, wed, None)
        self.assertEqual((len(months), months[0][0], months[-1][0]), (12, date(2026, 1, 1), date(2026, 12, 1)))
        # Helpers count their share of a set; warm-ups don't count.
        sets = train_stats.sets_per_muscle([("barbell-bench-press", "normal"), ("barbell-bench-press", "warmup")])
        self.assertEqual(sets, {"Chest": 1.0, "Front Delts": 0.6, "Triceps": 0.6})
        ladder = train_stats.medal_ladder(12_000, train_stats.VOLUME_MEDALS, train_stats.tonnes)
        self.assertEqual((ladder["earned"], ladder["next"], ladder["next_label"]), (3, 25_000, "25 t"))

        client_id = self._create_client(name="Alice")
        bob = self._create_client(name="Bob")
        self._create_user("alice_user", "pass123", role="client", client_id=client_id)
        self._login("alice_user", "pass123")
        url = self._start_workout(client_id)
        heavy = [{"id": "barbell-bench-press", "sets": [{"kg": "100", "reps": "10", "done": True}] * 2}]
        self.assertEqual(self._finish(url, heavy).status_code, 200)
        # 2,000 kg: the first workout and the 1 t medal, on the summary.
        page = self.client.get(url.split("?")[0] + "?done=1").data.decode()
        self.assertIn("New medal", page)
        self.assertIn("1 t lifted in total", page)
        self.assertIn("Your first workout", page)
        self.assertIn('data-m="Chest"', page)

        stats = self.client.get(f"/train/{client_id}/stats?range=7")
        self.assertEqual(stats.status_code, 200)
        html = stats.data.decode()
        self.assertIn("2,000", html)
        self.assertIn("Chest · 2 sets", html)
        self.assertIn("Next medal: 5 t", html)
        self.assertIn("Stats, muscles and medals", self.client.get(f"/train/{client_id}/history").data.decode())
        self.assertEqual(self.client.get(f"/train/{client_id}/stats?range=bogus").status_code, 200)
        self.assertEqual(self.client.get(f"/train/{bob}/stats").status_code, 403)

    def test_workout_access_discard_and_cleanup(self):
        alice = self._create_client(name="Alice")
        bob = self._create_client(name="Bob")
        self._create_user("alice_user", "pass123", role="client", client_id=alice)
        self._create_user("coach", "pass123", role="admin")
        self._login("coach", "pass123")
        url = self._start_workout(alice)
        self.assertEqual(self._finish(url, [{"id": "push-up", "sets": [{"reps": "20", "done": True}]}]).status_code, 200)
        coach_logged = url
        self.client.get("/logout")

        self._login("alice_user", "pass123")
        self.assertEqual(self.client.post(f"/train/{bob}/workouts/start").status_code, 403)
        self.assertEqual(self.client.get(coach_logged).status_code, 200)
        self.assertIn("Logged by your coach", self.client.get(f"/train/{alice}/history").data.decode())
        self.assertEqual(self.client.post(f"{coach_logged}/delete").status_code, 403)
        url = self._start_workout(alice)
        self.client.post(f"{url}/discard")
        with app.app_context():
            self.assertEqual(workouts.Workout.query.count(), 1)
        url = self._start_workout(alice)
        self._finish(url, [{"id": "push-up", "sets": [{"reps": "25", "done": True}]}])
        with app.app_context():
            latest = workouts.Workout.query.order_by(workouts.Workout.id.desc()).first()
            self.assertEqual(latest.record_count, 1)  # most reps, beating 20
        self.assertEqual(self.client.post(f"{url}/delete").status_code, 302)
        self.client.get("/logout")

        self._login("coach", "pass123")
        self.client.post(f"/delete/{alice}")
        with app.app_context():
            self.assertEqual(workouts.Workout.query.count(), 0)
            self.assertEqual(workouts.WorkoutSet.query.count(), 0)

    # ----- Dishes -----
    def _dish_foods(self, client_id):
        with app.app_context():
            rice = FoodItem(client_id=client_id, name="Rice", calories_per_100g=130, protein_per_100g=2.7, carbs_per_100g=28, fat_per_100g=0.3)
            chicken = FoodItem(client_id=client_id, name="Chicken", calories_per_100g=165, protein_per_100g=31, fat_per_100g=3.6)
            oil = FoodItem(client_id=client_id, name="Olive oil", calories_per_100g=884, fat_per_100g=100)
            db.session.add_all([rice, chicken, oil])
            db.session.commit()
            return rice.id, chicken.id, oil.id

    def test_dish_save_log_edit_and_delete(self):
        client_id = self._create_client(name="Dana")
        self._create_user("dana_user", "pass123", client_id=client_id)
        rice, chicken, oil = self._dish_foods(client_id)
        self._login("dana_user", "pass123")
        base = f"/client/{client_id}/nutrition"

        resp = self.client.post(f"{base}/dishes/save", json={"name": "  Chicken   rice bowl ", "items": [
            {"food_id": rice, "amount": "200", "unit": "g"}, {"food_id": chicken, "amount": 150, "unit": "g"}]})
        body = resp.get_json()
        self.assertTrue(body["success"], body)
        dish = body["dishes"][0]
        self.assertEqual(dish["name"], "Chicken rice bowl")
        self.assertEqual(dish["calories"], round(260 + 247.5, 1))
        self.assertEqual(len(dish["items"]), 2)

        # Log it with one amount changed for this time; the saved dish stays as it was.
        resp = self.client.post(f"{base}/dishes/log", json={
            "dish_id": dish["id"], "name": dish["name"], "meal_type": "lunch", "logged_for": "2026-03-21",
            "items": [{"food_id": rice, "amount": 100, "unit": "g"}, {"food_id": chicken, "amount": 150, "unit": "g"}]})
        body = resp.get_json()
        self.assertTrue(body["success"], body)
        summary = body["nutrition_summary"]
        lunch = next(m for m in summary["meal_sections"] if m["key"] == "lunch")
        self.assertEqual(len(lunch["items"]), 1)
        row = lunch["items"][0]
        self.assertEqual(row["food_name"], "Chicken rice bowl")
        self.assertEqual(row["quantity_label"], "2 ingredients")
        self.assertAlmostEqual(row["calories"], 130 + 247.5, places=1)
        self.assertEqual([i["food_name"] for i in row["ingredients"]], ["Rice", "Chicken"])
        self.assertAlmostEqual(summary["totals"]["calories"], 130 + 247.5, places=1)
        with app.app_context():
            self.assertEqual(db.session.get(dishes.Dish, dish["id"]).items[0]["amount"], 200)
            entries = FoodLogEntry.query.filter_by(client_id=client_id).order_by(FoodLogEntry.id).all()
            self.assertEqual(len(entries), 2)
            group = entries[0].dish_group
            self.assertTrue(group and all(e.dish_group == group for e in entries))
            rice_log, chicken_log = entries[0].id, entries[1].id

        page = self.client.get(f"/client/{client_id}?tab=nutrition&nutrition_date=2026-03-21").data.decode()
        self.assertIn(f'data-dish-log="{group}"', page)
        self.assertIn("Chicken rice bowl", page)

        # Edit in the diary: more chicken, rice taken out, oil added, moved to dinner.
        resp = self.client.post(f"{base}/dish-logs/{group}/edit", json={
            "name": "Chicken bowl", "meal_type": "dinner",
            "items": [{"log_id": chicken_log, "amount": 200, "unit": "g"}, {"food_id": oil, "amount": 10, "unit": "g"}]})
        body = resp.get_json()
        self.assertTrue(body["success"], body)
        dinner = next(m for m in body["nutrition_summary"]["meal_sections"] if m["key"] == "dinner")
        row = dinner["items"][0]
        self.assertEqual(row["food_name"], "Chicken bowl")
        self.assertAlmostEqual(row["calories"], 330 + 88.4, places=1)
        self.assertAlmostEqual(row["fat"], 7.2 + 10, places=1)
        with app.app_context():
            entries = FoodLogEntry.query.filter_by(client_id=client_id).order_by(FoodLogEntry.id).all()
            self.assertEqual([e.food_name for e in entries], ["Chicken", "Olive oil"])
            self.assertEqual(entries[0].id, chicken_log)
            self.assertIsNone(db.session.get(FoodLogEntry, rice_log))
            self.assertEqual({e.meal_type for e in entries}, {"dinner"})

        # Bad input changes nothing.
        resp = self.client.post(f"{base}/dish-logs/{group}/edit", json={"items": []})
        self.assertEqual(resp.status_code, 400)
        resp = self.client.post(f"{base}/dish-logs/{group}/edit", json={"items": [{"log_id": chicken_log, "amount": 0, "unit": "g"}]})
        self.assertEqual(resp.status_code, 400)
        with app.app_context():
            self.assertEqual(FoodLogEntry.query.filter_by(client_id=client_id).count(), 2)

        # Deleting the saved dish keeps the diary; removing the diary row removes all of it.
        self.assertTrue(self.client.post(f"{base}/dishes/{dish['id']}/delete").get_json()["success"])
        with app.app_context():
            self.assertEqual(FoodLogEntry.query.filter_by(client_id=client_id).count(), 2)
        self.assertEqual(self.client.post(f"{base}/dish-logs/{group}/delete").status_code, 302)
        with app.app_context():
            self.assertEqual(FoodLogEntry.query.filter_by(client_id=client_id).count(), 0)

    def test_new_dish_can_be_saved_while_logging(self):
        client_id = self._create_client(name="Eli")
        self._create_user("eli_user", "pass123", client_id=client_id)
        rice, chicken, _ = self._dish_foods(client_id)
        self._login("eli_user", "pass123")
        resp = self.client.post(f"/client/{client_id}/nutrition/dishes/log", json={
            "name": "Plate", "save": True, "meal_type": "dinner", "logged_for": "2026-03-21",
            "items": [{"food_id": rice, "amount": 1, "unit": "cup"}]})
        self.assertEqual(resp.status_code, 400)  # a cup of rice needs its size first
        resp = self.client.post(f"/client/{client_id}/nutrition/dishes/log", json={
            "name": "Plate", "save": True, "meal_type": "dinner", "logged_for": "2026-03-21",
            "items": [{"food_id": rice, "amount": 150, "unit": "g"}, {"food_id": chicken, "amount": 100, "unit": "g"}]})
        body = resp.get_json()
        self.assertTrue(body["saved"])
        self.assertEqual([d["name"] for d in body["dishes"]], ["Plate"])
        with app.app_context():
            dish_id = dishes.Dish.query.one().id
            self.assertEqual({e.dish_id for e in FoodLogEntry.query.all()}, {dish_id})

    def test_dishes_belong_to_their_client(self):
        alice = self._create_client(name="Alice")
        bob = self._create_client(name="Bob")
        self._create_user("alice_user", "pass123", client_id=alice)
        self._create_user("bob_user", "pass123", client_id=bob)
        self._create_user("coach", "pass123", role="admin")
        rice, chicken, _ = self._dish_foods(alice)
        self._login("alice_user", "pass123")
        dish = self.client.post(f"/client/{alice}/nutrition/dishes/save", json={
            "name": "Bowl", "items": [{"food_id": rice, "amount": 100, "unit": "g"}]}).get_json()["dishes"][0]
        self.client.post(f"/client/{alice}/nutrition/dishes/log", json={
            "dish_id": dish["id"], "name": "Bowl", "logged_for": "2026-03-21",
            "items": [{"food_id": rice, "amount": 100, "unit": "g"}]})
        with app.app_context():
            group = FoodLogEntry.query.first().dish_group
        self.client.get("/logout")

        self._login("bob_user", "pass123")
        self.assertEqual(self.client.post(f"/client/{alice}/nutrition/dishes/save", json={"name": "X", "items": []}).status_code, 403)
        self.assertEqual(self.client.post(f"/client/{alice}/nutrition/dish-logs/{group}/edit", json={}).status_code, 403)
        self.assertEqual(self.client.post(f"/client/{alice}/nutrition/dish-logs/{group}/delete").status_code, 403)
        self.assertEqual(self.client.post(f"/client/{bob}/nutrition/dish-logs/{group}/delete").status_code, 404)
        self.assertEqual(self.client.post(f"/client/{bob}/nutrition/dishes/{dish['id']}/delete").status_code, 404)
        self.client.get("/logout")

        self._login("coach", "pass123")
        page = self.client.get(f"/client/{alice}?tab=nutrition&nutrition_date=2026-03-21").data.decode()
        self.assertIn(f'data-dish-log="{group}"', page)
        self.client.post(f"/delete/{alice}")
        with app.app_context():
            self.assertEqual(dishes.Dish.query.count(), 0)
            self.assertEqual(FoodLogEntry.query.count(), 0)

if __name__ == "__main__":
    unittest.main()
