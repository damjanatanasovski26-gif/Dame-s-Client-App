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

3D exercise library (TalkToFit, about 300 MB of 3D files kept in a storage bucket, not in the database):
1. In the project canvas: **+ New → Bucket**. Name it e.g. `exercise-data`.
2. Upload the files once, from your PC (needs the bucket's **full-access** keys from its Credentials tab):
   ```bash
   git clone --depth 1 https://github.com/cihataykas/talktofit-3d-exercises.git ../talktofit
   # put these four in .env (never commit it): EXERCISE_S3_BUCKET, EXERCISE_S3_ENDPOINT,
   # EXERCISE_S3_ACCESS_KEY_ID, EXERCISE_S3_SECRET_ACCESS_KEY
   python scripts/upload_exercise_data.py ../talktofit --cors https://<your app domain>
   ```
   `--cors` lists every address the app is opened on (custom domain and the `.up.railway.app` one). Re-running skips files already uploaded.
3. In the **app service** variables, reference the bucket with its **read-only** keys (the app only reads):
   - `EXERCISE_S3_BUCKET=${{exercise-data.BUCKET}}`
   - `EXERCISE_S3_ENDPOINT=${{exercise-data.ENDPOINT}}`
   - `EXERCISE_S3_REGION=${{exercise-data.REGION}}`
   - `EXERCISE_S3_ACCESS_KEY_ID=${{exercise-data.READ_ONLY_ACCESS_KEY_ID}}`
   - `EXERCISE_S3_SECRET_ACCESS_KEY=${{exercise-data.READ_ONLY_SECRET_ACCESS_KEY}}`
   - `EXERCISE_S3_URL_STYLE=path` only if the bucket's Credentials tab says to use path-style URLs.

   `exercise-data` is the bucket's name in these lines: use your bucket's own name, or add each one
   with **New Variable → Add Reference** and pick the bucket. Variables go on the **app** service (not
   the bucket), and Railway only applies them after you click **Deploy** on the staged changes.

   Without these the library still works, and the 3D viewer says the models aren't set up. Signed in
   as the coach, that message also names the variables the app can't find (names only, never values).
   Exercise pictures in the lists ship with the app (`static/images/exercises/<id>.webp`, rendered from
   the 3D clips with the same player), so they show even without the bucket.
   The catalog (names, muscles, form mistakes) is in `exercise_library/catalog.json`; rebuild it with
   `python scripts/build_exercise_catalog.py ../talktofit` when TalkToFit adds exercises. New 3D files
   go under a new `EXERCISE_S3_PREFIX` (default `talktofit/v1`) so phones don't keep old cached copies.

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
