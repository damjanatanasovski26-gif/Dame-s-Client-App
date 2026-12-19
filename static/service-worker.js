const CACHE_NAME = "trainer-app-v53";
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
      Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k)))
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
