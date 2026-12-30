function dsStripFlashParams() {
  // Flash messages (msg=/err=) are delivered via redirect query params. If we
  // leave them in the URL, a plain browser refresh re-requests that same URL
  // and Flask shows the same "X updated" message again. The message has
  // already been rendered into the page at this point, so it's safe to strip
  // the params from the address bar right after.
  const url = new URL(window.location.href);
  if (url.searchParams.has("msg") || url.searchParams.has("err")) {
    url.searchParams.delete("msg");
    url.searchParams.delete("err");
    window.history.replaceState(window.history.state, "", url.toString());
  }
}
dsStripFlashParams();
window.addEventListener("ds:content-updated", dsStripFlashParams);

(function () {
  // Opens: <button data-ds-modal-open="modal-id">
  // Closes: <button data-ds-modal-close> inside the modal, backdrop click, or Escape.
  document.addEventListener("click", function (event) {
    const opener = event.target.closest("[data-ds-modal-open]");
    if (opener) {
      const modal = document.getElementById(opener.getAttribute("data-ds-modal-open"));
      if (modal) modal.classList.add("is-open");
      return;
    }

    const closer = event.target.closest("[data-ds-modal-close]");
    if (closer) {
      const modal = closer.closest("[data-ds-modal]");
      if (modal) modal.classList.remove("is-open");
      return;
    }

    if (event.target.matches("[data-ds-modal].is-open")) {
      event.target.classList.remove("is-open");
    }
  });

  document.addEventListener("keydown", function (event) {
    if (event.key !== "Escape") return;
    document.querySelectorAll("[data-ds-modal].is-open").forEach(function (modal) {
      modal.classList.remove("is-open");
    });
  });
})();

(function () {
  // Segmented sub-nav: <button data-ds-segment="panel-id"> toggles <div data-ds-segment-panel="panel-id" hidden>
  // Delegated at document level (not bound per-element) so it keeps working after AJAX content swaps.
  document.addEventListener("click", function (event) {
    const btn = event.target.closest("[data-ds-segment]");
    if (!btn) return;
    const group = btn.closest("[data-ds-segmented]");
    if (!group) return;
    const scope = group.closest("[data-ds-segment-scope]") || document;
    const target = btn.getAttribute("data-ds-segment");
    group.querySelectorAll("[data-ds-segment]").forEach(function (b) {
      b.classList.toggle("active", b === btn);
    });
    scope.querySelectorAll("[data-ds-segment-panel]").forEach(function (panel) {
      panel.hidden = panel.getAttribute("data-ds-segment-panel") !== target;
    });
  });
})();

function dsInitAlerts(root) {
  (root || document).querySelectorAll("[data-ds-alert]").forEach(function (alertEl) {
    if (alertEl.dataset.dsAlertArmed) return;
    alertEl.dataset.dsAlertArmed = "1";
    window.setTimeout(function () {
      // Fade and fold it up together, so the page below slides up instead of leaving an empty gap.
      alertEl.style.height = alertEl.offsetHeight + "px";
      alertEl.style.overflow = "hidden";
      void alertEl.offsetHeight;
      alertEl.style.transition = "opacity 200ms ease, height 260ms ease, padding 260ms ease, margin 260ms ease";
      alertEl.style.opacity = "0";
      alertEl.style.height = "0px";
      alertEl.style.paddingTop = alertEl.style.paddingBottom = "0px";
      const parent = alertEl.parentElement;
      const gap = parent ? parseFloat(getComputedStyle(parent).rowGap) || 0 : 0;
      alertEl.style.marginBottom = -gap + "px";  // fold up the column gap after it too
      window.setTimeout(function () { alertEl.remove(); }, 280);
    }, 4200);
  });
}
dsInitAlerts(document);

// Custom file input: <input class="ds-file-field__input"> + sibling [data-ds-file-name].
document.addEventListener("change", function (event) {
  const input = event.target.closest(".ds-file-field__input");
  if (!input) return;
  const field = input.closest(".ds-file-field");
  const nameEl = field && field.querySelector("[data-ds-file-name]");
  if (!nameEl) return;
  const files = input.files;
  if (!files || !files.length) {
    nameEl.textContent = "No file chosen";
  } else if (files.length === 1) {
    nameEl.textContent = files[0].name;
  } else {
    nameEl.textContent = files.length + " files selected";
  }
});

/* ==========================================================================
   Custom confirm modal — replaces window.confirm().
   Usage: <form data-ds-confirm="Delete this goal?"> or
          <button data-ds-confirm="Delete this?"> (for non-form actions)
   ========================================================================== */
var dsConfirmPendingAction = null;

function dsShowConfirm(message, onConfirm) {
  const modal = document.getElementById("dsConfirmModal");
  const msgEl = document.getElementById("dsConfirmMessage");
  if (!modal || !msgEl) { onConfirm(); return; }
  msgEl.textContent = message || "This action cannot be undone.";
  dsConfirmPendingAction = onConfirm;
  modal.classList.add("is-open");
}

document.addEventListener("click", function (event) {
  if (event.target.closest("#dsConfirmCancel") || (event.target.id === "dsConfirmModal")) {
    dsConfirmPendingAction = null;
    return;
  }
  if (event.target.closest("#dsConfirmOk")) {
    const action = dsConfirmPendingAction;
    dsConfirmPendingAction = null;
    document.getElementById("dsConfirmModal")?.classList.remove("is-open");
    if (action) action();
  }
});

/* ==========================================================================
   Generic AJAX navigation — no backend changes needed.
   Server routes already redirect back to a normal HTML page after a POST;
   we just fetch that same round-trip instead of letting the browser do a
   full navigation, then swap #dsPageRoot's content in place.

   - Every <form method="post"> is intercepted automatically.
   - Links opt in explicitly via data-ds-nav (file-download links like CSV
     export/backup are left as normal navigation on purpose).
   - data-ds-confirm on a form/button shows the custom modal first.
   ========================================================================== */
function dsRunScripts(root) {
  root.querySelectorAll("script").forEach(function (old) {
    const fresh = document.createElement("script");
    for (const attr of old.attributes) fresh.setAttribute(attr.name, attr.value);
    fresh.textContent = old.textContent;
    old.replaceWith(fresh);
  });
}

function dsSetLoading(isLoading) {
  const root = document.getElementById("dsPageRoot");
  if (root) root.classList.toggle("ds-loading", isLoading);
}

function dsSwapPage(html, finalUrl, method) {
  const parser = new DOMParser();
  const doc = parser.parseFromString(html, "text/html");
  const newRoot = doc.getElementById("dsPageRoot");
  const root = document.getElementById("dsPageRoot");
  if (!newRoot || !root) {
    // finalUrl is only safe to re-request when this came from a GET (a real
    // navigable page). For a failed POST (e.g. a stale CSRF token after the
    // session expired), finalUrl is the form's own POST-only action URL —
    // re-requesting it via location.href would GET it and hit a 405.
    // Reloading the current page is always safe and also refreshes the
    // session/CSRF token for the next attempt.
    if (method && method !== "GET") {
      window.location.reload();
    } else {
      window.location.href = finalUrl;
    }
    return;
  }
  document.title = doc.title;
  document.body.className = doc.body.className;
  root.innerHTML = newRoot.innerHTML;
  dsSyncHistory(finalUrl || window.location.href);
  // A real browser navigation always starts scrolled to the top; since this
  // is just an innerHTML swap, the browser has no reason to reset scroll on
  // its own, so whatever position you were at on the previous page carries
  // over (e.g. landing mid-list after opening a client from a scrolled
  // dashboard).
  window.scrollTo(0, 0);
  dsRunScripts(root);
  dsInitAlerts(root);
  window.dispatchEvent(new CustomEvent("ds:content-updated"));
}

function dsNavigate(url, fetchOptions) {
  dsSetLoading(true);
  const method = ((fetchOptions && fetchOptions.method) || "GET").toUpperCase();
  const options = Object.assign({ credentials: "same-origin", cache: "no-store" }, fetchOptions);
  options.headers = Object.assign(
    { "Accept": "text/html", "Cache-Control": "no-cache", "X-Requested-With": "XMLHttpRequest" },
    options.headers || {}
  );
  return fetch(url, options)
    .then(function (resp) {
      if (!resp.ok && resp.status >= 500) throw new Error("Server error");
      return resp.text().then(function (html) {
        dsSwapPage(html, resp.url, method);
      });
    })
    .catch(function () {
      // Same reasoning as in dsSwapPage: only re-request the target URL
      // directly when it's a GET. A failed POST falls back to reloading the
      // current page instead of GETing a POST-only endpoint.
      if (method === "GET") {
        window.location.href = url;
      } else {
        window.location.reload();
      }
    })
    .finally(function () {
      dsSetLoading(false);
    });
}

function dsSubmitFormAjax(form, submitter) {
  const formData = new FormData(form);
  // A normal submit sends the clicked button's name=value (e.g. save_action=save_and_log); FormData(form) doesn't.
  if (submitter && submitter.name && !submitter.disabled) formData.append(submitter.name, submitter.value);
  const method = (form.getAttribute("method") || "GET").toUpperCase();
  const url = form.getAttribute("action") || window.location.href;
  if (method === "GET") {
    const params = new URLSearchParams(formData);
    dsNavigate(url + (url.includes("?") ? "&" : "?") + params.toString(), { method: "GET" });
  } else {
    dsNavigate(url, { method: method, body: formData });
  }
}

document.addEventListener("submit", function (event) {
  if (event.defaultPrevented) return;
  const form = event.target;
  if (!(form instanceof HTMLFormElement)) return;
  if (form.hasAttribute("data-no-ajax")) return;

  const confirmMsg = form.getAttribute("data-ds-confirm");
  if (confirmMsg) {
    event.preventDefault();
    const submitter = event.submitter;
    dsShowConfirm(confirmMsg, function () { dsSubmitFormAjax(form, submitter); });
    return;
  }

  event.preventDefault();
  dsSubmitFormAjax(form, event.submitter);
});

document.addEventListener("click", function (event) {
  const link = event.target.closest("[data-ds-nav]");
  if (!link) return;
  if (event.metaKey || event.ctrlKey || event.shiftKey || event.button !== 0) return;
  event.preventDefault();
  dsNavigate(link.getAttribute("href"), { method: "GET" });
});

/* ==========================================================================
   Phone back button = the page's own back arrow.
   History is kept to at most two entries for the app: a "base" entry, plus a
   "top" entry while the page has a back arrow ([data-ds-back]). Pressing the
   phone's back button pops "top", and we follow the page's back arrow instead
   of replaying every step taken on the page. On a main page (no arrow) there
   is only "base", so back leaves the app as usual.
   ========================================================================== */
let dsPendingBaseUrl = null;
let dsCurrentUrl = window.location.href;

function dsPageBackLink() {
  return document.querySelector("#dsPageRoot [data-ds-back]");
}

function dsSyncHistory(url) {
  dsCurrentUrl = url;
  const onTop = Boolean(window.history.state && window.history.state.ds === "top");
  if (dsPageBackLink()) {
    if (onTop) {
      window.history.replaceState({ ds: "top" }, "", url);
    } else {
      window.history.replaceState({ ds: "base" }, "", url);
      window.history.pushState({ ds: "top" }, "", url);
    }
  } else if (onTop) {
    // Back on a main page: drop the extra entry, then point the base entry here.
    dsPendingBaseUrl = url;
    window.history.back();
  } else {
    window.history.replaceState({ ds: "base" }, "", url);
  }
}

window.addEventListener("popstate", function () {
  if (dsPendingBaseUrl) {
    window.history.replaceState({ ds: "base" }, "", dsPendingBaseUrl);
    dsPendingBaseUrl = null;
    return;
  }
  // An open sheet or dialog closes first, like on a native app.
  const openSheet = document.querySelector(".ui-sheet-backdrop.is-open");
  const backLink = dsPageBackLink();
  if (openSheet && backLink) {
    openSheet.classList.remove("is-open");
    // The base entry may still carry an earlier page's address; put this page's back.
    window.history.replaceState({ ds: "base" }, "", dsCurrentUrl);
    window.history.pushState({ ds: "top" }, "", dsCurrentUrl);
    return;
  }
  if (backLink) {
    dsNavigate(backLink.getAttribute("href"), { method: "GET" });
    return;
  }
  // An older entry from before this system (e.g. a full page load): just show it.
  dsNavigate(window.location.href, { method: "GET" });
});

dsSyncHistory(window.location.href);

/* ==========================================================================
   Hold for actions: hold an item marked [data-hold] for about half a second (or right-click
   it) and its actions open in a sheet. The actions are the item's own controls: elements with
   [data-hold-act="Label"] inside it, and the items of a ··· menu (.ui-menu__item) inside it.
   An action runs by clicking the control it came from, so confirms and handlers stay the same.
   Optional: data-hold-icon="trash" (an icon from #dsHoldIcons), data-hold-danger, and on the
   item data-hold-title (else its .ui-row__title) and data-hold-from (see actionsOf).
   ========================================================================== */
(function () {
  const HOLD_MS = 480;
  // swallow: the finger that held is still down; the click its release makes is not a tap.
  let timer = 0, startX = 0, startY = 0, holder = null, firedAt = 0, swallow = false;

  function actionsOf(item) {
    const own = Array.from(item.querySelectorAll("[data-hold-act], .ui-menu__item")).filter(function (src) {
      const owner = src.closest("[data-hold]");
      return owner === item || !owner;
    });
    // A link can't hold forms, so its actions can live in a hidden block: data-hold-from="id".
    const from = item.getAttribute("data-hold-from") && document.getElementById(item.getAttribute("data-hold-from"));
    const more = from ? Array.from(from.querySelectorAll("[data-hold-act], .ui-menu__item")) : [];
    return own.concat(more).filter(function (src) { return !src.disabled && src.getAttribute("aria-disabled") !== "true"; });
  }
  function iconFor(src) {
    const name = src.getAttribute("data-hold-icon");
    const bank = name && document.querySelector('#dsHoldIcons [data-icon="' + name + '"] svg');
    const svg = bank || src.querySelector("svg");
    return svg ? svg.cloneNode(true) : null;
  }
  function labelFor(src) {
    return src.getAttribute("data-hold-act") || (src.textContent || "").trim() || src.getAttribute("aria-label") || "";
  }
  function openFor(item) {
    const sheet = document.getElementById("dsHoldSheet");
    const actions = actionsOf(item);
    if (!sheet || !actions.length) return false;
    const titleEl = item.querySelector(".ui-row__title");
    document.getElementById("dsHoldTitle").textContent =
      item.getAttribute("data-hold-title") || (titleEl ? titleEl.textContent.trim() : "");
    const list = document.getElementById("dsHoldList");
    list.textContent = "";
    actions.forEach(function (src) {
      const b = document.createElement("button");
      b.type = "button";
      const danger = src.hasAttribute("data-hold-danger") || src.classList.contains("ui-menu__item--danger");
      b.className = "ui-holdsheet__item" + (danger ? " is-danger" : "");
      const ic = iconFor(src);
      if (ic) b.appendChild(ic);
      const span = document.createElement("span");
      span.textContent = labelFor(src);
      b.appendChild(span);
      b.addEventListener("click", function () {
        sheet.classList.remove("is-open");
        const menu = src.closest("details.ui-menu");
        if (menu) menu.open = false;
        src.click();
      });
      list.appendChild(b);
    });
    if (navigator.vibrate) { try { navigator.vibrate(15); } catch (e) {} }
    firedAt = Date.now();
    swallow = true;
    sheet.classList.add("is-open");
    return true;
  }
  // For a control that opens an item's actions (a swipe's pencil): no finger is holding then.
  window.dsOpenActions = function (item) { const ok = openFor(item); swallow = false; return ok; };
  function cancel() {
    clearTimeout(timer);
    if (holder) holder.classList.remove("is-holding");
    holder = null;
  }

  document.addEventListener("pointerdown", function (e) {
    cancel();
    swallow = false;
    if (e.button !== 0) return;
    const item = e.target.closest("[data-hold]");
    if (!item || e.target.closest("input, textarea, select, [contenteditable], summary, .ui-menu__panel")) return;
    if (!actionsOf(item).length) return;
    holder = item; startX = e.clientX; startY = e.clientY;
    item.classList.add("is-holding");
    timer = setTimeout(function () {
      const target = holder;
      cancel();
      if (target) openFor(target);
    }, HOLD_MS);
  });
  document.addEventListener("pointermove", function (e) {
    if (holder && (Math.abs(e.clientX - startX) > 10 || Math.abs(e.clientY - startY) > 10)) cancel();
  });
  ["pointerup", "pointercancel"].forEach(function (name) { document.addEventListener(name, cancel); });
  window.addEventListener("scroll", cancel, true);
  // Right-click on a computer; on Android a long press also fires this, maybe before the timer.
  document.addEventListener("contextmenu", function (e) {
    const item = e.target.closest("[data-hold]");
    if (!item || e.target.closest("input, textarea, select, [contenteditable]")) return;
    e.preventDefault();
    if (Date.now() - firedAt < 800) return;
    cancel();
    openFor(item);
  });
  // The release that ends a hold must not open the item, or press an action under the finger.
  document.addEventListener("click", function (e) {
    if (!swallow) return;
    swallow = false;
    e.preventDefault();
    e.stopPropagation();
  }, true);
})();

/* ==========================================================================
   Sheets: drag one down to close it (touch), as in native apps. It starts only when what is
   under the finger is scrolled to its top, so dragging inside a list still scrolls the list.
   ========================================================================== */
(function () {
  let sheet = null, startX = 0, startY = 0, lastY = 0, lastT = 0, speed = 0, decided = false;
  function scrolledInside(target, sheetEl) {
    for (let n = target; n; n = n.parentElement) {
      if (n.scrollTop > 0) return true;
      if (n === sheetEl) break;
    }
    return false;
  }
  document.addEventListener("touchstart", function (e) {
    sheet = null;
    if (e.touches.length !== 1) return;
    const s = e.target.closest(".ui-sheet-backdrop.is-open > .ui-sheet");
    if (!s || e.target.closest("input, textarea, select, [data-no-sheet-drag]") || scrolledInside(e.target, s)) return;
    if (window.matchMedia("(min-width: 720px)").matches) return;  // centred dialog there
    sheet = s; decided = false; speed = 0;
    startX = e.touches[0].clientX; startY = lastY = e.touches[0].clientY; lastT = e.timeStamp;
  }, { passive: true });
  document.addEventListener("touchmove", function (e) {
    if (!sheet) return;
    const y = e.touches[0].clientY, dy = y - startY, dx = e.touches[0].clientX - startX;
    if (!decided) {
      if (Math.abs(dy) < 8 && Math.abs(dx) < 8) return;
      decided = true;
      if (!(dy > 0 && Math.abs(dy) > Math.abs(dx))) { sheet = null; return; }
      sheet.style.transition = "none";
    }
    if (e.cancelable) e.preventDefault();
    if (e.timeStamp > lastT) speed = (y - lastY) / (e.timeStamp - lastT);
    lastY = y; lastT = e.timeStamp;
    sheet.style.transform = "translateY(" + Math.max(0, dy) + "px)";
  }, { passive: false });
  function end() {
    const s = sheet;
    sheet = null;
    if (!s || !decided) return;
    const dy = lastY - startY;
    s.style.transition = "transform 220ms ease";
    if (dy > 110 || (dy > 30 && speed > 0.3)) {  // far enough, or a quick flick
      s.style.transform = "translateY(100%)";
      s.parentElement.classList.remove("is-open");
      setTimeout(function () { s.style.transition = ""; s.style.transform = ""; }, 260);
    } else {
      s.style.transform = "";
      setTimeout(function () { s.style.transition = ""; }, 230);
    }
  }
  document.addEventListener("touchend", end);
  document.addEventListener("touchcancel", end);
})();

/* ==========================================================================
   Reorder by holding and dragging: dsSortable(list, { item: ".ui-rx", handle: ".ui-rx__head",
   onMove: function (from, to) {} }). While dragging the list has .is-sorting, which folds each
   card to its handle (CSS), so the whole list fits on screen.
   ========================================================================== */
window.dsSortable = function (list, opts) {
  const HOLD_MS = 420;
  let timer = 0, sx = 0, sy = 0, drag = null, swallow = false, raf = 0;
  const items = function () { return Array.from(list.children).filter(function (n) { return n.matches(opts.item); }); };
  function clearHold() {
    clearTimeout(timer);
    list.querySelectorAll(".is-holding").forEach(function (n) { n.classList.remove("is-holding"); });
  }
  list.addEventListener("pointerdown", function (e) {
    swallow = false;
    if (e.button !== 0 || drag) return;
    const handle = e.target.closest(opts.handle);
    if (!handle || e.target.closest("input, textarea, select, summary, .ui-menu__panel, .ui-swipe__acts") || handle.classList.contains("is-swiped")) return;
    const card = handle.closest(opts.item);
    if (!card || items().length < 2) return;
    sx = e.clientX; sy = e.clientY;
    clearHold();
    handle.classList.add("is-holding");
    timer = setTimeout(function () { clearHold(); start(card, sy); }, HOLD_MS);
  });
  document.addEventListener("pointermove", function (e) {
    if (drag) { move(e.clientY); return; }
    if (timer && (Math.abs(e.clientX - sx) > 8 || Math.abs(e.clientY - sy) > 8)) clearHold();
  });
  document.addEventListener("pointerup", function () { clearHold(); if (drag) drop(); });
  document.addEventListener("pointercancel", function () { clearHold(); if (drag) drop(); });
  document.addEventListener("touchmove", function (e) { if (drag && e.cancelable) e.preventDefault(); }, { passive: false });
  list.addEventListener("click", function (e) { if (swallow) { swallow = false; e.preventDefault(); e.stopPropagation(); } }, true);
  list.addEventListener("contextmenu", function (e) { if (e.target.closest(opts.handle)) e.preventDefault(); });

  function start(card, y) {
    const all = items();
    list.classList.add("is-sorting");
    if (navigator.vibrate) { try { navigator.vibrate(15); } catch (e) {} }
    // Folding moved the held card: scroll so it is under the finger again.
    const r = card.getBoundingClientRect();
    window.scrollBy(0, r.top + r.height / 2 - y);
    const sy0 = window.scrollY;
    const boxes = all.map(function (n) { const b = n.getBoundingClientRect(); return { top: b.top + sy0, h: b.height }; });
    const from = all.indexOf(card);
    const step = all.length > 1 ? Math.abs(boxes[1].top - boxes[0].top) : boxes[from].h;
    drag = { card: card, all: all, from: from, to: from, boxes: boxes, step: step,
             center0: boxes[from].top + boxes[from].h / 2, y: y };
    card.classList.add("is-dragging");
    move(y);
  }
  function move(y) {
    drag.y = y;
    const center = y + window.scrollY;
    drag.card.style.transform = "translateY(" + (center - drag.center0) + "px)";
    let to = 0;
    drag.boxes.forEach(function (b, i) { if (i !== drag.from && b.top + b.h / 2 < center) to += 1; });
    drag.to = to;
    drag.all.forEach(function (n, i) {
      if (i === drag.from) return;
      let shift = 0;
      if (i > drag.from && i <= to) shift = -drag.step;
      else if (i < drag.from && i >= to) shift = drag.step;
      n.style.transform = shift ? "translateY(" + shift + "px)" : "";
    });
    // Near the top or bottom of the screen, scroll the page along.
    const edge = 80, h = window.innerHeight;
    const speed = y < edge ? -Math.ceil((edge - y) / 6) : y > h - edge ? Math.ceil((y - (h - edge)) / 6) : 0;
    cancelAnimationFrame(raf);
    if (speed) raf = requestAnimationFrame(function () { window.scrollBy(0, speed); if (drag) move(drag.y); });
  }
  function drop() {
    cancelAnimationFrame(raf);
    const d = drag;
    drag = null;
    swallow = true;
    d.all.forEach(function (n) { n.style.transform = ""; });
    d.card.classList.remove("is-dragging");
    list.classList.remove("is-sorting");
    if (d.to !== d.from) opts.onMove(d.from, d.to);
    // Unfolded: put the moved card's top where the finger let go.
    const moved = items()[d.to];
    if (moved) window.scrollBy(0, moved.getBoundingClientRect().top - d.y + 30);
  }
};

/* ==========================================================================
   Swipe a row left to show its actions behind it (on the right):
   dsSwipeActions(row, [{ label, icon: "<svg…>", danger: true, run: function () {} }]).
   Returns the wrapper to put in the row's place.
   ========================================================================== */
(function () {
  let openRow = null;
  // The actions are hidden unless a row is being swiped or is open (their colour would show
  // at its rounded corners otherwise).
  function settle(row) {
    setTimeout(function () { if (!row.classList.contains("is-swiped")) row.parentElement.classList.remove("is-moving"); }, 240);
  }
  function closeOpen() {
    if (!openRow) return;
    openRow.style.transform = "";
    openRow.classList.remove("is-swiped");
    settle(openRow);
    openRow = null;
  }
  document.addEventListener("pointerdown", function (e) {
    if (openRow && !e.target.closest(".ui-swipe") ) closeOpen();
  });
  window.dsSwipeActions = function (row, actions) {
    const wrap = document.createElement("div");
    wrap.className = "ui-swipe";
    const acts = document.createElement("div");
    acts.className = "ui-swipe__acts";
    actions.forEach(function (a) {
      const b = document.createElement("button");
      b.type = "button";
      b.className = "ui-swipe__btn" + (a.danger ? " is-danger" : "");
      b.innerHTML = a.icon;
      b.setAttribute("aria-label", a.label);
      b.addEventListener("click", function () { closeOpen(); a.run(); });
      acts.appendChild(b);
    });
    row.classList.add("ui-swipe__row");
    wrap.append(acts, row);
    const width = function () { return acts.offsetWidth || 112; };
    let sx = 0, sy = 0, base = 0, x = 0, horiz = null, tracking = false, swallow = false;
    row.addEventListener("pointerdown", function (e) {
      if (e.button !== 0 || e.target.closest("input, textarea, select, .ui-menu__panel")) return;
      tracking = true; horiz = null; swallow = false;
      sx = e.clientX; sy = e.clientY;
      base = row.classList.contains("is-swiped") ? -width() : 0;
    });
    row.addEventListener("pointermove", function (e) {
      if (!tracking) return;
      const dx = e.clientX - sx, dy = e.clientY - sy;
      if (horiz === null) {
        if (Math.abs(dx) < 8 && Math.abs(dy) < 8) return;
        horiz = Math.abs(dx) > Math.abs(dy) * 1.2;
        if (!horiz) { tracking = false; return; }
        try { row.setPointerCapture(e.pointerId); } catch (err) {}
        row.style.transition = "none";
        wrap.classList.add("is-moving");
        if (openRow && openRow !== row) closeOpen();
      }
      x = Math.min(0, Math.max(-width() - 24, base + dx));
      row.style.transform = "translateX(" + x + "px)";
    });
    function end() {
      if (!tracking) return;
      tracking = false;
      if (!horiz) {
        // A tap on an open row closes it instead of opening the item.
        if (row.classList.contains("is-swiped")) { swallow = true; closeOpen(); }
        return;
      }
      swallow = true;
      row.style.transition = "";
      if (x < -width() / 2) {
        row.style.transform = "translateX(" + -width() + "px)";
        row.classList.add("is-swiped");
        openRow = row;
      } else {
        row.style.transform = "";
        row.classList.remove("is-swiped");
        if (openRow === row) openRow = null;
        settle(row);
      }
    }
    row.addEventListener("pointerup", end);
    row.addEventListener("pointercancel", function () { if (horiz) end(); else tracking = false; });
    // Registered before the page's own click handlers on the row, so it can stop them too.
    row.addEventListener("click", function (e) { if (swallow) { swallow = false; e.preventDefault(); e.stopImmediatePropagation(); } }, true);
    return wrap;
  };
})();
