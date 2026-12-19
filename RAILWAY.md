# Railway Deployment

## 1) Create services
- Create a new Railway project from this repo.
- Add a **PostgreSQL** service in the same project.

## 2) Configure app variables
Set these in your app service:

- `TRAINER_APP_ENV=production`
- `TRAINER_APP_SECRET_KEY=<long-random-secret>`
- `SESSION_COOKIE_SECURE=1`
- `FORCE_HTTPS=1`
- `SESSION_COOKIE_SAMESITE=Lax`
- `TRUST_PROXY=1`
- `FLASK_DEBUG=0`
- `APP_TIMEZONE=Europe/Skopje` (default; controls what "today" means for weeks, due dates and reminders)
- `ADMIN_DEFAULT_PASSWORD=<strong password>` (optional; used only if no admin exists yet. If unset, a random password is generated and printed once in the deploy log)

Database URL:
- Preferred: set `TRAINER_DATABASE_URI` to Railway Postgres connection string.
- Alternative: rely on Railway `DATABASE_URL` (already supported by app code).

Optional nutrition/OCR variables:
- `USDA_API_KEY=<your USDA FoodData Central key>`
- `GOOGLE_VISION_API_KEY=<your Google Cloud Vision API key>` (preferred production OCR)
- `GOOGLE_VISION_FEATURE_TYPE=DOCUMENT_TEXT_DETECTION`
- `GOOGLE_VISION_LANGUAGE_HINTS=en,mk,sq`
- `TESSERACT_CMD=/usr/bin/tesseract` (already set in the Docker image, only override if needed)
- `TESSERACT_LANGS=eng+mkd+sqi+deu` (English, Macedonian, Albanian, German; already set in the Docker image)

Optional push reminders:
- Run `python -m flask --app app generate-push-keys` once and copy the output into Railway variables:
  - `PUSH_VAPID_PUBLIC_KEY=<generated public key>`
  - `PUSH_VAPID_PRIVATE_KEY=<generated private key>`
  - `PUSH_VAPID_SUBJECT=mailto:<your contact email>`
- Schedule `python -m flask --app app send-payment-reminders` once per day. It sends current-plan reminders at 7, 3, and 1 day remaining, plus one overdue reminder.
- Schedule `python -m flask --app app send-weight-reminders` every day at 12:00 PM in your preferred timezone. It sends: "Please log your weight for the day."
- Clients must log in on their phone, open Payments, and tap **Enable Reminders** on that device. The same device subscription receives both payment and weight reminders.

## 3) Build/start
Railway should build from the included `Dockerfile`.
That image installs:
- Python dependencies from `requirements.txt`
- `tesseract-ocr`
- English OCR data
- Macedonian OCR data
- Albanian OCR data

The container start command automatically runs:
- `flask db upgrade`
- `flask seed-admin`
- `gunicorn`

## 4) Manual one-time checks
After the first deploy:

- Verify the app service is actually using the `Dockerfile`
- Confirm your PostgreSQL variables are attached
- If this database existed before migrations, run once in the Railway shell:

```bash
python -m flask --app app db stamp head
```

## 5) Verify
- Open `/ping` and confirm `PING OK`
- Log in with admin
- Verify add/edit/session/payment flows
- Verify USDA import works in the Nutrition tab
- Verify label scan works in the Nutrition tab
