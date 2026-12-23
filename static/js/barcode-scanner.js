/*
  Barcode scanner for food logging (EAN-13, EAN-8, UPC-A, UPC-E).

  Uses the browser's own BarcodeDetector where it exists (Chrome on Android) and falls back
  to ZXing (static/js/vendor, loaded only when needed) on browsers without it, such as Safari on iPhone.

    BarcodeScanner.start(videoEl, { zxingSrc, onCode, onTorch })  -> Promise (rejects on camera errors)
    BarcodeScanner.stop()
    BarcodeScanner.toggleTorch()                                    -> Promise<boolean>
    BarcodeScanner.decodeFile(file, zxingSrc)                       -> Promise<string|null>
*/
(function () {
  "use strict";
  if (window.BarcodeScanner) return; // page swaps re-run scripts: keep the one instance that owns the camera

  const NATIVE_FORMATS = ["ean_13", "ean_8", "upc_a", "upc_e"];
  const SCAN_INTERVAL_MS = 120;

  let detectorPromise = null;
  let zxingPromise = null;
  let stream = null;
  let running = false;
  let timer = null;
  let torchOn = false;
  let session = 0; // bumped by stop(): a start() still waiting on the camera then gives up
  const canvas = document.createElement("canvas");
  const ctx = canvas.getContext("2d", { willReadFrequently: true });

  function loadScript(src) {
    if (window.ZXing) return Promise.resolve();
    if (!zxingPromise) {
      zxingPromise = new Promise(function (resolve, reject) {
        const s = document.createElement("script");
        s.src = src;
        s.async = true;
        s.onload = function () { resolve(); };
        s.onerror = function () { zxingPromise = null; reject(new Error("zxing-load")); };
        document.head.appendChild(s);
      });
    }
    return zxingPromise;
  }

  async function nativeDetector() {
    if (!("BarcodeDetector" in window)) return null;
    try {
      const supported = await window.BarcodeDetector.getSupportedFormats();
      const formats = NATIVE_FORMATS.filter(function (f) { return supported.indexOf(f) !== -1; });
      if (!formats.length) return null;
      const detector = new window.BarcodeDetector({ formats: formats });
      return async function (source) {
        const found = await detector.detect(source);
        return found.length ? found[0].rawValue : null;
      };
    } catch (e) {
      return null;
    }
  }

  async function zxingDetector(src) {
    await loadScript(src);
    const Z = window.ZXing;
    const hints = new Map();
    hints.set(Z.DecodeHintType.POSSIBLE_FORMATS, [Z.BarcodeFormat.EAN_13, Z.BarcodeFormat.EAN_8, Z.BarcodeFormat.UPC_A, Z.BarcodeFormat.UPC_E]);
    hints.set(Z.DecodeHintType.TRY_HARDER, true);
    const reader = new Z.MultiFormatReader();
    reader.setHints(hints);
    return async function (source) {
      try {
        const bitmap = new Z.BinaryBitmap(new Z.HybridBinarizer(new Z.HTMLCanvasElementLuminanceSource(source)));
        return reader.decodeWithState(bitmap).getText();
      } catch (e) {
        return null; // NotFoundException etc.: no barcode in this frame
      } finally {
        reader.reset();
      }
    };
  }

  function getDetector(src) {
    if (!detectorPromise) {
      detectorPromise = nativeDetector().then(function (d) { return d || zxingDetector(src); });
      detectorPromise.catch(function () { detectorPromise = null; });
    }
    return detectorPromise;
  }

  // Draw a source (video frame or image) into the shared canvas, scaled so the long side
  // is at most maxSide. When crop is set only the middle band is kept: that is where the
  // on-screen frame asks people to hold the barcode, and a smaller image decodes faster.
  function drawToCanvas(source, w, h, maxSide, crop) {
    let sx = 0, sy = 0, sw = w, sh = h;
    if (crop) {
      sw = Math.round(w * 0.9);
      sh = Math.round(h * 0.6);
      sx = Math.round((w - sw) / 2);
      sy = Math.round((h - sh) / 2);
    }
    const scale = Math.min(1, maxSide / Math.max(sw, sh));
    canvas.width = Math.max(1, Math.round(sw * scale));
    canvas.height = Math.max(1, Math.round(sh * scale));
    ctx.drawImage(source, sx, sy, sw, sh, 0, 0, canvas.width, canvas.height);
    return canvas;
  }

  function drawRotated(img, w, h, maxSide) {
    const scale = Math.min(1, maxSide / Math.max(w, h));
    canvas.width = Math.max(1, Math.round(h * scale));
    canvas.height = Math.max(1, Math.round(w * scale));
    ctx.save();
    ctx.translate(canvas.width, 0);
    ctx.rotate(Math.PI / 2);
    ctx.drawImage(img, 0, 0, w, h, 0, 0, canvas.height, canvas.width);
    ctx.restore();
    return canvas;
  }

  function cleanCode(raw) {
    const code = String(raw || "").replace(/\D/g, "");
    return [8, 12, 13, 14].indexOf(code.length) !== -1 ? code : null;
  }

  async function start(video, opts) {
    stop();
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      const err = new Error("no-camera");
      err.name = "NotSupportedError";
      throw err;
    }
    const mine = session;
    const detectPromise = getDetector(opts.zxingSrc);
    const media = await navigator.mediaDevices.getUserMedia({
      audio: false,
      video: { facingMode: { ideal: "environment" }, width: { ideal: 1280 }, height: { ideal: 720 } },
    });
    if (mine !== session) { // closed while the permission prompt was up
      media.getTracks().forEach(function (t) { t.stop(); });
      return;
    }
    stream = media;
    running = true;
    video.setAttribute("playsinline", "");
    video.muted = true;
    video.srcObject = stream;
    await video.play().catch(function () {});

    const track = stream.getVideoTracks()[0];
    const caps = track && track.getCapabilities ? track.getCapabilities() : {};
    if (caps.focusMode && caps.focusMode.indexOf("continuous") !== -1) {
      track.applyConstraints({ advanced: [{ focusMode: "continuous" }] }).catch(function () {});
    }
    if (opts.onTorch) opts.onTorch(Boolean(caps.torch));

    const detect = await detectPromise;
    if (!running || mine !== session) return;

    let last = null;
    const tick = async function () {
      if (!running || mine !== session) return;
      if (video.readyState >= 2 && video.videoWidth) {
        const code = cleanCode(await detect(drawToCanvas(video, video.videoWidth, video.videoHeight, 1280, true)));
        if (!running || mine !== session) return;
        // Ask for the same number twice in a row: a single misread frame never reaches the server.
        if (code && code === last) {
          stop();
          if (navigator.vibrate) navigator.vibrate(60);
          opts.onCode(code);
          return;
        }
        last = code || last;
      }
      timer = window.setTimeout(tick, SCAN_INTERVAL_MS);
    };
    tick();
  }

  function stop() {
    session += 1;
    running = false;
    torchOn = false;
    if (timer) { window.clearTimeout(timer); timer = null; }
    if (stream) {
      stream.getTracks().forEach(function (t) { t.stop(); });
      stream = null;
    }
  }

  async function toggleTorch() {
    const track = stream && stream.getVideoTracks()[0];
    if (!track) return false;
    try {
      await track.applyConstraints({ advanced: [{ torch: !torchOn }] });
      torchOn = !torchOn;
    } catch (e) { /* not supported */ }
    return torchOn;
  }

  // The page's CSP allows data: images but not blob: URLs, so no URL.createObjectURL here.
  function loadImage(file) {
    if (window.createImageBitmap) {
      return window.createImageBitmap(file).then(function (bmp) { return { src: bmp, w: bmp.width, h: bmp.height }; });
    }
    return new Promise(function (resolve, reject) {
      const reader = new FileReader();
      reader.onerror = reject;
      reader.onload = function () {
        const el = new Image();
        el.onload = function () { resolve({ src: el, w: el.naturalWidth, h: el.naturalHeight }); };
        el.onerror = reject;
        el.src = reader.result;
      };
      reader.readAsDataURL(file);
    });
  }

  async function decodeFile(file, zxingSrc) {
    const detect = await getDetector(zxingSrc);
    const img = await loadImage(file);
    // Whole photo, then the middle band at a higher scale (small barcodes in big photos),
    // then turned 90 degrees (barcode photographed upright on a standing package).
    return cleanCode(await detect(drawToCanvas(img.src, img.w, img.h, 1600, false)))
      || cleanCode(await detect(drawToCanvas(img.src, img.w, img.h, 1600, true)))
      || cleanCode(await detect(drawRotated(img.src, img.w, img.h, 1600)));
  }

  window.BarcodeScanner = { start: start, stop: stop, toggleTorch: toggleTorch, decodeFile: decodeFile };
})();
