# Exercise library

682 exercises from [TalkToFit 3D Exercises](https://github.com/cihataykas/talktofit-3d-exercises) (MIT), commit `61230a8`.

| What | Where |
| --- | --- |
| Names, muscles, form mistakes, equipment, category | `catalog.json` (built by `scripts/build_exercise_catalog.py`) |
| 3D clips, rigs, skins, equipment (~300 MB) | storage bucket, uploaded by `scripts/upload_exercise_data.py`; never in git |
| 3D player (TalkToFit's `web/src/player` + three.js r188) | `static/js/vendor/ttf-player.js` |
| Licence texts shown at `/licenses` | `licenses/` |

## Rebuilding the player

The player is TalkToFit's TypeScript, bundled with three.js into one ES module:

```bash
mkdir player-build && cd player-build
cp -r ../talktofit/web/src/player src/player
echo "export { ExercisePlayer } from './player'" > src/entry.ts
npm init -y && npm install --ignore-scripts three@0.188.0 esbuild@0.25.12
npx esbuild src/entry.ts --bundle --format=esm --minify --target=es2020 --legal-comments=none \
  --banner:js="/*! TalkToFit 3D exercise player (commit <sha>), MIT, (c) 2026 Mustafa Cihat Aykaş. three.js r188, MIT, (c) 2010-2026 three.js authors. Licences: /licenses */" \
  --outfile=../static/js/vendor/ttf-player.js
```

Use the three.js version from TalkToFit's `package-lock.json`. When the clip format changes, upload the new
files under a new `EXERCISE_S3_PREFIX` and bump `EXERCISE_CACHE` in `static/service-worker.js`.
