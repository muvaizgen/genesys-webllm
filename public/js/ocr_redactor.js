// public/js/ocr_redactor.js
// Robust OCR redaction with verbose logs + safe fallbacks (Canvas → ImageData → Blob)

let _ocrReady = false;
let _tess = null;

export async function loadOCR() {
  if (_ocrReady) { console.log('[OCR] Using cached module'); return true; }

  if (typeof window !== 'undefined' && window.Tesseract) {
    _tess = window.Tesseract;
    _ocrReady = true;
    console.log('[OCR] Loaded from window.Tesseract');
    return true;
  }
  try {
    _tess = await import('https://cdn.jsdelivr.net/npm/tesseract.js@5/dist/tesseract.esm.min.js');
    _ocrReady = true;
    console.log('[OCR] Loaded Tesseract ESM from CDN');
    return true;
  } catch (e) {
    console.warn('[OCR] Failed to load Tesseract:', e);
    _ocrReady = false;
    return false;
  }
}

/* Aadhaar Verhoeff + PAN helpers */
const VER_D = [
  [0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],
  [3,4,0,1,2,8,9,5,6,7],[4,0,1,2,3,9,5,6,7,8],[5,9,8,7,6,0,4,3,2,1],
  [6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],[8,7,6,5,9,3,2,1,0,4],
  [9,8,7,6,5,4,3,2,1,0]
];
const VER_P = [
  [0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],
  [8,9,1,6,0,4,3,5,2,7],[9,4,5,3,1,2,6,8,7,0],[4,2,8,6,5,7,3,9,0,1],
  [2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]
];
function verhoeffValid12(s) {
  if (!/^\d{12}$/.test(s)) return false;
  let c = 0, i = 0;
  for (let pos = s.length - 1; pos >= 0; pos--, i++) {
    c = VER_D[c][VER_P[i % 8][parseInt(s[pos], 10)]];
  }
  return c === 0;
}
function isPAN(s) { return /^[A-Z]{5}\d{4}[A-Z]$/.test(s); }

/* Image decode helpers (with fallbacks) */
async function blobToImageBitmap(blob){
  if ('ImageDecoder' in window) {
    try {
      const dec = new ImageDecoder({ data: blob, type: blob.type || 'image/*' });
      const { image } = await dec.decode();
      const bmp = await createImageBitmap(image);
      image.close && image.close();
      return bmp;
    } catch (e) { console.warn('[OCR] ImageDecoder failed; falling back:', e); }
  }
  if ('createImageBitmap' in window) {
    try { return await createImageBitmap(blob); }
    catch (e) { console.warn('[OCR] createImageBitmap failed; falling back:', e); }
  }
  return await new Promise((res, rej) => {
    const img = new Image();
    img.onload = () => res(img);
    img.onerror = rej;
    img.src = URL.createObjectURL(blob);
  });
}

function drawBoxes(canvas, imgBitmap, boxes){
  const w = imgBitmap.width, h = imgBitmap.height;
  canvas.width = w; canvas.height = h;
  const ctx = canvas.getContext('2d');
  ctx.drawImage(imgBitmap, 0, 0, w, h);
  ctx.fillStyle = '#000'; ctx.globalAlpha = 1.0;
  for (const b of boxes) {
    const x = Math.max(0, Math.floor(b.x0));
    const y = Math.max(0, Math.floor(b.y0));
    const ww = Math.max(1, Math.ceil(b.x1 - b.x0));
    const hh = Math.max(1, Math.ceil(b.y1 - b.y0));
    ctx.fillRect(x, y, ww, hh);
  }
}

/* ===== Core: generate redaction boxes from OCR words ===== */
function computeBoxesLast4(words){
  const boxes = [];
  const entities = new Set();

  // Normalize words and keep raw text too
    const allChars = [];
const ws = words.map(w => {
    const raw = (w.text || '').trim();
    const text = raw.replace(/\s+/g, ' ').trim();
    const has = (obj, key) => obj && Object.prototype.hasOwnProperty.call(obj, key);

    const x0 = has(w, 'x0') ? w.x0 : (w.bbox && has(w.bbox, 'x0') ? w.bbox.x0 : (w.bbox && has(w.bbox, 'x') ? w.bbox.x : 0));
    const y0 = has(w, 'y0') ? w.y0 : (w.bbox && has(w.bbox, 'y0') ? w.bbox.y0 : (w.bbox && has(w.bbox, 'y') ? w.bbox.y : 0));

    let x1;
    if (has(w, 'x1')) x1 = w.x1;
    else if (w.bbox && has(w.bbox, 'x1')) x1 = w.bbox.x1;
    else {
      const bx0 = w.bbox && has(w.bbox, 'x0') ? w.bbox.x0 : 0;
      const bw  = w.bbox && has(w.bbox, 'w')  ? w.bbox.w  : 0;
      x1 = (bx0 + bw) || 0;
    }

    let y1;
    if (has(w, 'y1')) y1 = w.y1;
    else if (w.bbox && has(w.bbox, 'y1')) y1 = w.bbox.y1;
    else {
      const by0 = w.bbox && has(w.bbox, 'y0') ? w.bbox.y0 : 0;
      const bh  = w.bbox && has(w.bbox, 'h')  ? w.bbox.h  : 0;
      y1 = (by0 + bh) || 0;
    }

        const chars = Array.isArray(w.symbols) ? w.symbols.map(s => ({
      ch: (s.text||'').trim(),
      x0: (s.bbox&&s.bbox.x0)!=null ? s.bbox.x0 : (s.x0!=null?s.x0:0),
      y0: (s.bbox&&s.bbox.y0)!=null ? s.bbox.y0 : (s.y0!=null?s.y0:0),
      x1: (s.bbox&&s.bbox.x1)!=null ? s.bbox.x1 : (s.x1!=null?s.x1:0),
      y1: (s.bbox&&s.bbox.y1)!=null ? s.bbox.y1 : (s.y1!=null?s.y1:0)
    })).filter(c=>c.ch) : null;
    if (Array.isArray(chars)) { for (const c of chars) { allChars.push({ch: c.ch, x0: c.x0, y0: c.y0, x1: c.x1, y1: c.y1}); } }
    return { raw, text, x0, y0, x1, y1, chars };
  }).filter(w => w.text);

  const cleanUp   = s => String(s || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
  const digitsOnly= s => String(s || '').replace(/\D/g, '');

  // Map common OCR letter lookalikes to digits (e.g., 'O'->'0', 'I'/'l'->'1', 'Z'->'2', 'S'->'5', 'B'->'8', 'T'->'7', 'G'->'6', 'q'->'9')
  const DIGIT_LOOKALIKES = new Map([
    ['O','0'],['o','0'],['D','0'],['Q','0'],
    ['I','1'],['l','1'],['|','1'],['!','1'],
    ['Z','2'],
    ['S','5'],['s','5'],
    ['B','8'],
    ['T','7'],
    ['G','6'],
    ['q','9'],['g','9']
  ]);
  const normalizeDigitLike = (ch) => {
    if (!ch) return '';
    const c = String(ch).slice(0,1);
    if (/\d/.test(c)) return c;
    const u = c.toUpperCase();
    return DIGIT_LOOKALIKES.get(u) || '';
  };

  function pushFullBox(w){
    boxes.push({ x0: w.x0, y0: w.y0, x1: w.x1, y1: w.y1 });
  }

  function maskAllExceptLastN(word, totalChars, nKeep, alsoMaskTailChars) {
    const N = Math.max(totalChars, 1);
    const charW = (word.x1 - word.x0) / N;
    if (N > nKeep) {
      boxes.push({ x0: word.x0, y0: word.y0, x1: word.x0 + charW * (N - nKeep), y1: word.y1 });
    }
    if (alsoMaskTailChars && alsoMaskTailChars > 0) {
      boxes.push({ x0: word.x1 - charW * alsoMaskTailChars, y0: word.y0, x1: word.x1, y1: word.y1 });
    }
  }

  // Mask everything except [start, start+len) for a given token (by character index)
  function maskTokenExceptRange(word, totalChars, keepStart, keepLen){
    const N = Math.max(totalChars, 1);
    const charW = (word.x1 - word.x0) / N;
    const ks = Math.max(0, Math.min(N, keepStart));
    const ke = Math.max(ks, Math.min(N, keepStart + keepLen));
    if (ks > 0){
      boxes.push({ x0: word.x0, y0: word.y0, x1: word.x0 + ks*charW, y1: word.y1 });
    }
    if (ke < N){
      boxes.push({ x0: word.x0 + ke*charW, y0: word.y0, x1: word.x1, y1: word.y1 });
    }
  }

  // DOB helpers
  function isDOBLabel(s){
    const t = String(s||'').trim().toUpperCase().replace(/\s+/g,'');
    return t === 'DOB' || t === 'D.O.B' || t === 'D.O.B.' || t === 'DATEOFBIRTH';
    // Note: We don't mask the label itself, just the adjacent date value.
  }
  function isDOBDate(s){
    const t = String(s||'').trim();
    return /^(?:0[1-9]|[12]\d|3[01])[\/\-.](?:0[1-9]|1[0-2])[\/\-.](?:\d{2}|\d{4})$/.test(t);
  }

  // PAN finder → leave ONLY the 4 digits visible; mask all letters (including trailing check letter)
  
function tryPANFromTokens(startIdx) {
  // Concatenate up to 3 tokens into a 10‑char PAN core
  let acc = '';
  const pieces = []; // [{w, clean, len}]
  for (let j = 0; j < 3 && (startIdx + j) < ws.length; j++) {
    const w = ws[startIdx + j];
    const clean = cleanUp(w.text);
    if (!clean) break;
    acc += clean;
    pieces.push({ w, clean, len: clean.length });
    if (acc.length >= 10) break;
  }
  if (acc.length < 10) return 0;
  const core = acc.slice(0, 10);
  if (!/^[A-Z]{5}\d{4}[A-Z]$/.test(core)) return 0;

  // We keep the LAST 4 **characters** (e.g., '234F') visible and mask everything before that.
  const keepStart = core.length - 4; // 6 for PAN
  // Collect geometry across pieces
  const x0s = [], y0s = [], x1s = [], y1s = [];
  for (const p of pieces) { x0s.push(p.w.x0); y0s.push(p.w.y0); x1s.push(p.w.x1); y1s.push(p.w.y1); }
  const region = { x0: Math.min.apply(null, x0s), y0: Math.min.apply(null, y0s),
                   x1: Math.max.apply(null, x1s), y1: Math.max.apply(null, y1s) };

  // Try to compute an exact x boundary for the first kept character.
  let boundaryX = null;
  // Determine which piece contains index keepStart
  let cursor = 0;
  for (const p of pieces) {
    const start = cursor;
    const end = cursor + p.len;
    if (keepStart >= start && keepStart < end) {
      const idxInPiece = keepStart - start;
      if (Array.isArray(p.w.chars) && p.w.chars.length === p.len) {
        // use per‑char box
        boundaryX = p.w.chars[idxInPiece].x0;
      } else {
        // uniform
        const charW = (p.w.x1 - p.w.x0) / Math.max(p.len,1);
        boundaryX = p.w.x0 + idxInPiece * charW;
      }
      break;
    }
    cursor = end;
  }
  if (boundaryX == null) {
    // Fallback: assume last piece starts the keep window
    boundaryX = pieces[pieces.length-1].w.x0;
  }

  // Draw ONE continuous rectangle from far left to the boundary (with a tiny epsilon).
  const eps = 0.5; // px safety so we don't overlap the first visible char
  boxes.push({ x0: region.x0, y0: region.y0, x1: boundaryX - eps, y1: region.y1 });

  return pieces.length;
}


  for (let i = 0; i < ws.length; i++) {
    const w = ws[i];
    const tClean = cleanUp(w.text);
    const d = digitsOnly(tClean);

    // --- DOB detection ---
    if (isDOBDate(w.raw)) {
      pushFullBox(w);
      entities.add('DOB');
      continue;
    }
    if (isDOBLabel(w.raw) && i+1 < ws.length && isDOBDate(ws[i+1].raw)) {
      pushFullBox(ws[i+1]);
      entities.add('DOB');
      i += 1;
      continue;
    }

    // Aadhaar single-token
    if (/^\d{12}$/.test(d) && verhoeffValid12(d)) {
      maskAllExceptLastN(w, 12, 4, 0);
      entities.add('AADHAAR');
      continue;
    }

    // Aadhaar grouped 4-4-4
    if (i + 2 < ws.length) {
      const d1 = digitsOnly(cleanUp(ws[i + 1].text));
      const d2 = digitsOnly(cleanUp(ws[i + 2].text));
      if (/^\d{4}$/.test(d) && /^\d{4}$/.test(d1) && /^\d{4}$/.test(d2)) {
        const joined = d + d1 + d2;
        if (verhoeffValid12(joined)) {
          pushFullBox(ws[i]);
          pushFullBox(ws[i + 1]);
          entities.add('AADHAAR');
          i += 2;
          continue;
        }
      }
    }

    // PAN
    const consumed = tryPANFromTokens(i);
    if (consumed > 0) {
      entities.add('PAN');
      i += (consumed - 1);
      continue;
    }
  }

  
  // === Fallback: char-level line grouping to find Aadhaar even if tokens weren't segmented ===
  if (!entities.has('AADHAAR') && allChars.length > 0){
    // Convert to digit stream with lookalike normalization
    const digits = allChars.map(c => {
      const d = normalizeDigitLike(c.ch);
      return d ? {d, x0:c.x0, y0:c.y0, x1:c.x1, y1:c.y1} : null;
    }).filter(Boolean);

    // Group by text line using y-center proximity
    const lines = [];
    for (const ch of digits){
      const ymid = (ch.y0 + ch.y1) / 2;
      // find a line cluster within 12px or 2% of height (whichever larger)
      let placed = false;
      for (const ln of lines){
        const lnY = ln.y;
        const th = Math.max(12, 0.02 * (ch.y1 - ch.y0 + 1));
        if (Math.abs(ymid - lnY) <= th){
          ln.items.push(ch);
          ln.y = (ln.y * ln.items.length + ymid) / (ln.items.length + 1);
          placed = true;
          break;
        }
      }
      if (!placed){
        lines.push({y: ymid, items: [ch]});
      }
    }

    for (const ln of lines){
      // sort by x
      ln.items.sort((a,b)=> a.x0 - b.x0);
      const seq = ln.items.map(c=>c.d).join('');
      // Sliding window of 12 digits
      for (let i=0; i+11<ln.items.length; i++){
        const windowDigits = ln.items.slice(i, i+12);
        const s = windowDigits.map(c=>c.d).join('');
        if (/^\d{12}$/.test(s) && verhoeffValid12(s)){
          // mask first 8 digits (leave last 4 visible)
          const first8 = windowDigits.slice(0, 8);
          const x0 = Math.min(...first8.map(c=>c.x0));
          const y0 = Math.min(...first8.map(c=>c.y0));
          const x1 = Math.max(...first8.map(c=>c.x1));
          const y1 = Math.max(...first8.map(c=>c.y1));
          boxes.push({ x0, y0, x1, y1 });
          entities.add('AADHAAR');
          break;
        }
      }
    }
  }
return { boxes, entities: Array.from(entities) };
}

/* Recognize with fallbacks to avoid "Error attempting to read image" */
async function recognizeWithFallbacks(scheduler, canvas, imageData, blob) {
  const PSM = _tess && _tess.PSM ? _tess.PSM : { AUTO: 3 };
  try {
    console.log('[OCR] recognize() using Canvas …');
    const rect = { left: 0, top: 0, width: canvas.width, height: canvas.height };
    return await scheduler.addJob('recognize', canvas, { rectangle: rect, tessedit_pageseg_mode: PSM.AUTO });
  } catch (e1) {
    console.warn('[OCR] Canvas path failed:', e1);
  }
  try {
    console.log('[OCR] recognize() using ImageData …');
    return await scheduler.addJob('recognize', imageData, { tessedit_pageseg_mode: PSM.AUTO });
  } catch (e2) {
    console.warn('[OCR] ImageData path failed:', e2);
  }
  console.log('[OCR] recognize() using Blob …');
  return await scheduler.addJob('recognize', blob, { tessedit_pageseg_mode: PSM.AUTO });
}

export async function redactImageBlobWithMeta(blob){
  if (!blob || !(blob instanceof Blob) || !/^image\//i.test(blob.type)) {
    return { blob, entities: [] };
  }

  console.log('[OCR] ===== STARTING REDACTION =====');
  console.log('[OCR] Blob type:', blob.type, 'Size:', blob.size, 'bytes');

  const ok = await loadOCR();
  if (!ok) {
    console.error('[OCR] ❌ OCR not available');
    return { blob, entities: [] };
  }
  console.log('[OCR] ✓ OCR module ready');

  const { createWorker, createScheduler } = _tess;
  const scheduler = createScheduler();
  const worker = await createWorker('eng', 1, {
    corePath: 'https://cdn.jsdelivr.net/npm/tesseract.js-core@5/tesseract-core.wasm.js',
  });
  scheduler.addWorker(worker);

  try {
    console.log('[OCR] Starting redaction for image:', blob.type, blob.size, 'bytes');

    const imgBitmap = await blobToImageBitmap(blob);
    console.log('[OCR] Image decoded:', imgBitmap.width, 'x', imgBitmap.height);

    // Prepare canvas & imagedata once
    const canvas = document.createElement('canvas');
    canvas.width = imgBitmap.width;
    canvas.height = imgBitmap.height;
    const ctx = canvas.getContext('2d');
    ctx.drawImage(imgBitmap, 0, 0);
    const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);

    // OCR with fallbacks
    const { data } = await recognizeWithFallbacks(scheduler, canvas, imageData, blob);
    const words = Array.isArray(data && data.words) ? data.words : [];
    console.log('[OCR] Words recognized:', words.length);

    const { boxes, entities } = computeBoxesLast4(words);
    if (!boxes.length) {
      console.log('[OCR] No sensitive entities found in image.');
      await scheduler.terminate();
      return { blob, entities: [] };
    }

    const outCanvas = document.createElement('canvas');
    drawBoxes(outCanvas, imgBitmap, boxes);
    const outType = blob.type || 'image/png';
    const redactedBlob = await new Promise(res => outCanvas.toBlob(res, outType, 0.9));

    console.log('[OCR] Redaction complete. Entities:', entities);
    await scheduler.terminate();
    return { blob: redactedBlob || blob, entities };
  } catch (e) {
    console.warn('[OCR] Recognition failed:', e);
    try { await scheduler.terminate(); } catch {}
    return { blob, entities: [] };
  }
}

export async function redactImageFileWithMeta(file){
  if (!(file instanceof File)) return { file, entities: [] };
  const { blob, entities } = await redactImageBlobWithMeta(file);
  if (blob === file) return { file, entities };
  return { file: new File([blob], file.name, { type: blob.type || file.type }), entities };
}

// Optional global hook for quick testing
if (typeof window !== 'undefined') {
  window.__ocrRedact = { loadOCR, redactImageBlobWithMeta, redactImageFileWithMeta };
  loadOCR().catch(()=>{});
}