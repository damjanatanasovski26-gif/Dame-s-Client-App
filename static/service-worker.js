const CACHE_NAME = "trainer-app-v58";
// 3D exercise files (TalkToFit): kept across app updates, since they never change under one
// address. A new data version gets a new address (EXERCISE_S3_PREFIX) and a new cache name.
const EXERCISE_CACHE = "exercise-data-v1";
const EXERCISE_CACHE_MAX = 400;
const APP_SHELL = [
  "/manifest.webmanifest?v=5",
  "/static/images/coach.png",
  "/static/images/social/instagram.png",
  "/static/images/social/facebook.png",
  "/static/fonts/SofiaSansCondensed-Variable.woff2",
  "/static/fonts/Manrope-Variable.woff2",
  "/static/offline.html"
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(APP_SHELL)).catch(() => Promise.resolve())
  );
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k !== CACHE_NAME && k !== EXERCISE_CACHE).map((k) => caches.delete(k)))
    )
  );
  self.clients.claim();
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return;

  const url = new URL(req.url);
  const acceptsHtml = req.headers.get("accept") && req.headers.get("accept").includes("text/html");

  if (req.mode === "navigate" || acceptsHtml) {
    event.respondWith(
      fetch(req, { cache: "no-store" }).catch(() => caches.match("/static/offline.html"))
    );
    return;
  }

  if (url.origin === self.location.origin && url.pathname.startsWith("/exercise-data/")) {
    event.respondWith(exerciseFile(req));
    return;
  }

  if (url.origin !== self.location.origin) {
    event.respondWith(fetch(req));
    return;
  }

  if (url.pathname.startsWith("/static/") || url.pathname === "/manifest.webmanifest") {
    event.respondWith(
      caches.match(req).then((cached) => {
        if (cached) return cached;
        return fetch(req).then((res) => {
          const clone = res.clone();
          caches.open(CACHE_NAME).then((cache) => cache.put(req, clone)).catch(() => {});
          return res;
        });
      })
    );
    return;
  }

  event.respondWith(
    fetch(req).catch(() => caches.match(req))
  );
});

// Cache first. The app answers with a redirect to the storage bucket; the file is kept under
// the app's own address, so it is found again whatever signed link the bucket gave.
async function exerciseFile(req) {
  const cache = await caches.open(EXERCISE_CACHE);
  const key = new URL(req.url).pathname;
  const cached = await cache.match(key);
  if (cached) return cached;
  let res = await fetch(req);
  // A redirect the browser remembered can point at a link the bucket no longer accepts:
  // ask the app for a fresh one before giving up.
  if (!res.ok) res = await fetch(req, { cache: "reload" });
  if (res.ok && (res.type === "basic" || res.type === "cors")) {
    await cache.put(key, res.clone()).catch(() => {});
    trimExerciseCache(cache);
  }
  return res;
}

async function trimExerciseCache(cache) {
  const keys = await cache.keys();
  // Oldest first: drop the earliest entries once there are too many.
  for (const old of keys.slice(0, Math.max(0, keys.length - EXERCISE_CACHE_MAX))) {
    await cache.delete(old);
  }
}

self.addEventListener("push", (event) => {
  let payload = {};
  try {
    payload = event.data ? event.data.json() : {};
  } catch (err) {
    payload = {};
  }

  const title = payload.title || "Payment reminder";
  const options = {
    body: payload.body || "Your training payment has an update.",
    icon: payload.icon || "/static/images/barbell.png",
    badge: payload.badge || "/static/images/barbell.png",
    tag: payload.tag || "payment-reminder",
    renotify: true,
    data: {
      url: payload.url || "/"
    }
  };

  event.waitUntil(self.registration.showNotification(title, options));
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const targetUrl = new URL(event.notification.data && event.notification.data.url || "/", self.location.origin).href;

  event.waitUntil(
    clients.matchAll({ type: "window", includeUncontrolled: true }).then((clientList) => {
      for (const client of clientList) {
        if ("focus" in client) {
          client.navigate(targetUrl);
          return client.focus();
        }
      }
      if (clients.openWindow) return clients.openWindow(targetUrl);
      return undefined;
    })
  );
});
