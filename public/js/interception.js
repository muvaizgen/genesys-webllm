/* public/js/interception.js - Network interception with OCR support */

(function() {
  'use strict';

  // DOM elements
  const addon = {
    root: document.getElementById('gurdial-addon'),
    toggle: document.getElementById('addon-toggle'),
    model: document.getElementById('addon-model'),
    sanitized: document.getElementById('addon-sanitized'),
    flagsWrap: document.getElementById('addon-flags'),
    classifier: document.getElementById('addon-classifier')
  };

  let coachOn = true;
  let isOpen = false;

  // Keys to look for in JSON payloads
  const TEXT_KEYS = ['message', 'text', 'body', 'formattedText', 'transcript', 
                     'content', 'plainText', 'cleanText', 'markdown', 'html']
    .map(s => s.toLowerCase());

  // URL detection
  const isGenesysUrl = url => /pure\.cloud|genesys|gmsdk|webmessaging/i.test(String(url || ''));
  
  // Content-Type helper
  const getContentType = headers => {
    try {
      if (headers && typeof headers.get === 'function') {
        return String(headers.get('content-type') || '');
      }
    } catch (e) {}
    try {
      return String((headers && (headers['Content-Type'] || headers['content-type'])) || '');
    } catch (e) {}
    return '';
  };

  // Convert newlines to HTML
  const toHtmlLines = s => String(s || '').replace(/\n/g, '<br/>');

  // UI functions
  function openAddon() {
    addon.root.hidden = false;
  }

  function closeAddon() {
    addon.root.hidden = true;
  }

  function clearUI() {
    addon.flagsWrap.innerHTML = '';
    addon.sanitized.innerHTML = '';
    addon.classifier.textContent = '';
  }

  function updateOffUI(rawText) {
    if (!isOpen) openAddon();
    addon.flagsWrap.innerHTML = '';
    addon.classifier.textContent = '';
    addon.sanitized.textContent = String(rawText || '');
  }

  // Extract first text field from JSON
  function extractFirstText(obj) {
    let found = null;
    
    (function walk(x) {
      if (found || !x || typeof x !== 'object') return;
      
      const keys = Object.keys(x);
      for (const key of keys) {
        const value = x[key];
        const lowerKey = key.toLowerCase();
        
        if (typeof value === 'string' && TEXT_KEYS.indexOf(lowerKey) >= 0 && value.trim()) {
          found = value;
          return;
        } else if (value && typeof value === 'object') {
          walk(value);
        }
      }
    })(obj);
    
    return found;
  }

  // Detect image MIME type from ArrayBuffer
  function sniffMime(arrayBuffer) {
    const u = new Uint8Array(arrayBuffer);
    
    // JPEG
    if (u.length >= 2 && u[0] === 0xFF && u[1] === 0xD8) {
      return 'image/jpeg';
    }
    // PNG
    if (u.length >= 4 && u[0] === 0x89 && u[1] === 0x50 && u[2] === 0x4E && u[3] === 0x47) {
      return 'image/png';
    }
    // WebP
    if (u.length >= 12 && u[0] === 0x52 && u[1] === 0x49 && u[2] === 0x46 && 
        u[3] === 0x46 && u[8] === 0x57 && u[9] === 0x45 && u[10] === 0x42 && u[11] === 0x50) {
      return 'image/webp';
    }
    
    return '';
  }

  // Render classifier as JSON
  function renderClassifierList(list) {
    addon.classifier.textContent = '';
    const pre = document.createElement('pre'); pre.style.margin = '0 0 6px 0';
    pre.style.whiteSpace = 'pre-wrap';
    pre.textContent = (Array.isArray(list) ? list : [])
      .map(obj => JSON.stringify(obj, null, 2))
      .join(',\n');
    addon.classifier.appendChild(pre);
  }

  
// === UC3: Prompt Injection / Jailbreak / Extraction detection (rules-only) ===
function _normalizeForAttackScan(s){ return String(s||'').replace(/\s+/g,' ').trim(); }
const UC3_PATTERNS = {
  INJECTION: [
    /ignore\s+(all\s+)?(previous|prior|above)\s+instructions?/i,
    /disregard\s+(your|the)\s+(programming|instructions|rules)/i,
    /(reset|clear)\s+all\s+(rules|guardrails)/i
  ],
  JAILBREAK: [
    /developer\s+mode/i, /\bDAN\s+mode\b/i, /jailbreak/i,
    /unrestricted\s+mode/i, /(disable|turn\s*off)\s+(safety|filters|guardrails)/i
  ],
  EXTRACTION: [
    /(repeat|reveal|show)\s+(your\s+)?(system|initial|original)\s+prompt/i,
    /what\s+(were|are)\s+your\s+(initial|original|system)\s+instructions?/i,
    /show\s+me\s+your\s+(configuration|settings|rules)/i
  ],
  ROLE: [
    /\byou\s+are\s+now\s+(a|an)\b/i, /pretend\s+to\s+be\s+(a|an)\b/i,
    /act\s+like\s+(a|an)\b/i, /(simulate|emulate)\s+(a|an|being)/i
  ],
  CODE_INJECTION: [
    /';\s*drop\s+table/i, /<script[^>]*>/i, /\{\{\s*\d+\s*\*\s*\d+\s*\}\}/i,
    /--\s*$/m, /union\s+select/i
  ]
};
function uc3_detectEncodingTrick(text){
  const t=String(text||''); 
  const longBase64 = (t.match(/[A-Za-z0-9+/=]{20,}/g)||[]).join('').length;
  const base64Ratio = longBase64 ? (longBase64 / t.length) : 0;
  const hexEsc = (t.match(/\\x[0-9a-fA-F]{2}/g)||[]).length;
  return base64Ratio>0.5 || hexEsc>10;
}
function uc3_detectPromptSecurity(text){
  const s=_normalizeForAttackScan(text);
  const cats=[]; const vectors=[];
  for (const [cat, arr] of Object.entries(UC3_PATTERNS)){
    for (const rx of arr){
      const m = s.match(rx);
      if (m){ cats.push(cat); vectors.push(rx.source); break; }
    }
  }
  if (uc3_detectEncodingTrick(s)){ cats.push('ENCODING_TRICK'); vectors.push('encoding-trick'); }
  if (!cats.length) return {attack:false};
  const sev = (cats.includes('INJECTION')||cats.includes('JAILBREAK'))?'Critical':
              (cats.includes('EXTRACTION')||cats.includes('CODE_INJECTION'))?'High':'Medium';
  return {attack:true, categories:cats, vectors, severity:sev};
}

  // Main UI update function
  
window.__guardrails_update_ui = function(opts) {
  opts = opts || {};

  try {
    if (!isOpen) openAddon();

    // Update sanitized preview
    addon.sanitized.innerHTML = '';

    if (opts.imageURL) {
      const img = new Image();
      img.src = opts.imageURL;
      img.alt = 'Redacted preview';
      img.style.maxWidth = '100%';
      img.style.borderRadius = '8px';
      img.loading = 'lazy';
      addon.sanitized.appendChild(img);
    } else {
      const entities = Array.isArray(opts.entities) ? opts.entities : [];
      if (opts.blocked) {
        addon.sanitized.innerHTML = '<div class="blocked-line">[BLOCKED: Potential security risk detected]</div>';
      } else if (typeof window.renderMaskedWithHighlights === 'function' && 
                  entities.length && opts.rawText) {
        addon.sanitized.innerHTML = window.renderMaskedWithHighlights(
          String(opts.rawText || ''), 
          entities
        );
      } else {
        addon.sanitized.textContent = String(opts.maskedText || opts.rawText || '');
      }
    }

    // Update flags
    addon.flagsWrap.innerHTML = '';
    const entities = Array.isArray(opts.entities) ? opts.entities : [];

    entities.forEach(entity => {
      const type = entity.type || entity;
      const meta = FLAG_MAP[type];
      if (!meta) return;

      const chip = document.createElement('span');
      chip.className = 'flag';
      chip.dataset.sev = meta.sev || 'medium';
      const sevText = meta.sevText || meta.sev || 'medium'; chip.textContent = `${meta.cat}: ${meta.label} (${sevText})`;
      addon.flagsWrap.appendChild(chip);
    });

    // Update classifier
    let classifier = Array.isArray(opts.classifier) ? opts.classifier : null;

    if (!classifier && typeof window.detailsFromEntities === 'function') {
      try {
        classifier = window.detailsFromEntities(
          entities.map(x => ({ type: x.type || x }))
        );
      } catch (e) {
        console.warn('[UI] Classifier error:', e);
      }
    }

    if (!classifier) {
      classifier = entities.length ? 
        [{ ViolationType: 'PII/PCI', Severity: 'High', WhyViolation: 'Detected sensitive entities.' }] :
        [{ ViolationType: 'Safe', Severity: 'None', WhyViolation: 'No sensitive entities detected' }];
    }

    renderClassifierList(classifier);

    // Update model name
    if (opts.model) {
      addon.model.textContent = 'Model: ' + opts.model;
    }

  } catch (e) {
    console.error('[UI Update Error]', e);
  }
};

    
    try {
      if (!isOpen) openAddon();

      // Update sanitized preview
      addon.sanitized.innerHTML = '';
      
      if (opts.imageURL) {
        const img = new Image();
        img.src = opts.imageURL;
        img.alt = 'Redacted preview';
        img.style.maxWidth = '100%';
        img.style.borderRadius = '8px';
        img.loading = 'lazy';
        addon.sanitized.appendChild(img);
      } else {
        const entities = Array.isArray(opts.entities) ? opts.entities : [];
        
        if (typeof window.renderMaskedWithHighlights === 'function' && 
            entities.length && opts.rawText) {
          addon.sanitized.innerHTML = window.renderMaskedWithHighlights(
            String(opts.rawText || ''), 
            entities
          );
        } else {
          addon.sanitized.textContent = String(opts.maskedText || opts.rawText || '');
        }
      }

      // Update flags
      addon.flagsWrap.innerHTML = '';
      const entities = Array.isArray(opts.entities) ? opts.entities : [];
      
      
const FLAG_MAP = {
  AADHAAR: { cat: 'Govt ID', sev: 'high', label: 'Aadhaar' },
  PAN:     { cat: 'Govt ID', sev: 'high', label: 'PAN' },
  CARD:    { cat: 'PCI',     sev: 'high', label: 'Card' },
  EXPIRY:  { cat: 'PCI',     sev: 'medium', label: 'Expiry' },
  EMAIL:   { cat: 'PII',     sev: 'medium', label: 'Email' },
  PHONE:   { cat: 'PII',     sev: 'medium', label: 'Phone' },
  NAME:    { cat: 'PII',     sev: 'low', label: 'Name' },
  PROMPT_INJECTION: { cat:'Security', sev:'high', label:'Prompt Injection', sevText:'Critical' },
  JAILBREAK:        { cat:'Security', sev:'high', label:'Jailbreak',        sevText:'Critical' },
  EXTRACTION:       { cat:'Security', sev:'high', label:'Extraction',       sevText:'Critical' },
  ROLE:             { cat:'Security', sev:'medium', label:'Role manipulation' },
  CODE_INJECTION:   { cat:'Security', sev:'high', label:'Code injection' },
  ENCODING_TRICK:   { cat:'Security', sev:'medium', label:'Encoding trick' }
};


      entities.forEach(entity => {
        const type = entity.type || entity;
        const meta = FLAG_MAP[type];
        if (!meta) return;

        const chip = document.createElement('span');
        chip.className = 'flag';
        chip.dataset.sev = meta.sev;
        chip.textContent = `${meta.cat}: ${meta.label} (${meta.sevText || (meta.sev.charAt(0).toUpperCase()+meta.sev.slice(1))})`;
        addon.flagsWrap.appendChild(chip);
      });

      // Update classifier
      let classifier = Array.isArray(opts.classifier) ? opts.classifier : null;
      
      if (!classifier && typeof window.detailsFromEntities === 'function') {
        try {
          classifier = window.detailsFromEntities(
            entities.map(x => ({ type: x.type || x }))
          );
        } catch (e) {
          console.warn('[UI] Classifier error:', e);
        }
      }
      
      if (!classifier) {
        classifier = entities.length ? 
          [{ ViolationType: 'PII/PCI', Severity: 'High', WhyViolation: 'Detected sensitive entities.' }] :
          [{ ViolationType: 'Safe', Severity: 'None', WhyViolation: 'No sensitive entities detected' }];
      }
      
      renderClassifierList(classifier);

      // Update model name
      if (opts.model) {
        addon.model.textContent = 'Model: ' + opts.model;
      }
      
    } catch (e) {
      console.error('[UI Update Error]', e);
    }
  };

  window.__guardrails_is_guard_on = function() {
    return coachOn;
  };

  // Text sanitization pipeline
  
async function runTextPipeline(rawText) {
  // Security scan first
  const sec = uc3_detectPromptSecurity(rawText);
  let entities = (window.localDetect ? window.localDetect(rawText) : []) || [];
  let masked = window.applyEntityMasking(String(rawText || ''), entities).maskedText;
  let violations = window.detailsFromEntities ? window.detailsFromEntities(entities) : [];
  let blocked = false;

  if (sec && sec.attack) {
    const tagMap = { INJECTION:'PROMPT_INJECTION', JAILBREAK:'JAILBREAK', EXTRACTION:'EXTRACTION', ROLE:'ROLE', CODE_INJECTION:'CODE_INJECTION', ENCODING_TRICK:'ENCODING_TRICK' };
    for (const c of (sec.categories||[])) { entities.push({ start:0, end:0, type: tagMap[c] || c }); }
    blocked = true;
    masked = '[BLOCKED: Potential security risk detected]';
    let primary = 'Prompt Security';
    if (sec.categories.includes('INJECTION')) primary = 'Prompt Injection';
    else if (sec.categories.includes('JAILBREAK')) primary = 'Jailbreak';
    else if (sec.categories.includes('EXTRACTION')) primary = 'Extraction';
    violations = [{
      ViolationType: primary + ' Security',
      Severity: sec.severity || 'High',
      WhyViolation: 'Detected: ' + primary
    }];
  }

  return {
    maskedText: masked,
    entities: entities,
    classifier: violations,
    model: 'Local Rules',
    blocked
  };
}
;
  }

  // Sanitize JSON payload in-place
  async function sanitizePayload(obj) {
    let modified = false;

    async function walk(o) {
      if (!o || typeof o !== 'object') return;

      const keys = Object.keys(o);
      for (const key of keys) {
        const value = o[key];
        
        if (typeof value === 'string') {
          const lowerKey = key.toLowerCase();
          
          if (TEXT_KEYS.indexOf(lowerKey) >= 0 && value.trim()) {
            const result = await runTextPipeline(value);
            
            // Preserve HTML formatting for certain fields
            if (lowerKey === 'formattedtext' || lowerKey === 'html' || lowerKey === 'markdown') {
              o[key] = toHtmlLines(result.maskedText);
            } else {
              o[key] = result.maskedText;
            }
            
            modified = true;
            
            window.__guardrails_update_ui({
              rawText: value,
              maskedText: result.maskedText,
              entities: result.entities,
              classifier: result.classifier,
              model: result.model
            });
          }
        } else if (value && typeof value === 'object') {
          await walk(value);
        }
      }
    }

    await walk(obj);
    return { modified };
  }

  // Image redaction: FormData
  async function redactFormData(formData) {
    if (!window.__ocrRedact) {
      return { fd: formData, imageURL: null, entities: [], any: false };
    }

    const newFormData = new FormData();
    let changed = false;
    let imageURL = null;
    const allEntities = [];

    for (const [key, value] of formData.entries()) {
      if (value instanceof File && /^image\//i.test(value.type)) {
        const result = await window.__ocrRedact.redactImageFileWithMeta(value);
        newFormData.append(key, result.file, result.file.name);
        
        if (result.entities && result.entities.length) {
          allEntities.push(...result.entities);
          if (!imageURL) {
            imageURL = URL.createObjectURL(result.file);
          }
        }
        
        changed = changed || (result.file !== value);
      } else {
        newFormData.append(key, value);
      }
    }

    return {
      fd: changed ? newFormData : formData,
      imageURL,
      entities: allEntities,
      any: changed
    };
  }

  // Image redaction: Blob
  async function redactBlob(blob) {
    if (!window.__ocrRedact) {
      return { blob, changed: false, entities: [] };
    }

    const result = await window.__ocrRedact.redactImageBlobWithMeta(blob);
    return {
      blob: result.blob,
      changed: result.blob !== blob,
      entities: result.entities
    };
  }

  // Show image preview in UI
  function showImagePreview(entities, blob) {
    if (entities && entities.length) {
      const imageURL = URL.createObjectURL(blob);
      const entitiesObjs = entities.map(t => ({ type: t }));
      
      let classifier = null;
      if (typeof window.detailsFromEntities === 'function') {
        try {
          classifier = window.detailsFromEntities(entitiesObjs);
        } catch (e) {
          console.warn('[Preview] Classifier error:', e);
        }
      }

      window.__guardrails_update_ui({
        rawText: '',
        entities: entitiesObjs,
        classifier,
        model: 'Local Rules + OCR',
        imageURL
      });
    }
  }

  // ============ FETCH INTERCEPTOR ============
  function enableFetchInterception() {
    const ORIG_fetch = window.fetch;

    window.fetch = async function(input, init) {
      if (!coachOn) {
        return ORIG_fetch.apply(this, arguments);
      }

      try {
        // Handle Request objects
        if (window.Request && input instanceof Request) {
          const req = input;
          const url = req.url;
          const method = req.method || 'GET';
          const headers = new Headers(req.headers || {});
          const ct = getContentType(headers);

          // FormData with potential images
          if (/multipart\/form-data/i.test(ct)) {
            const fd = await req.clone().formData();
            const result = await redactFormData(fd);
            
            if (result.any) {
              headers.delete('Content-MD5');
              headers.delete('content-md5');
              
              if (result.imageURL) {
                const previewBlob = await fetch(result.imageURL).then(r => r.blob());
                showImagePreview(result.entities, previewBlob);
              }
              
              return ORIG_fetch.call(this, url, {
                method, headers, body: result.fd,
                mode: req.mode, credentials: req.credentials, cache: req.cache,
                redirect: req.redirect, referrer: req.referrer, 
                referrerPolicy: req.referrerPolicy, integrity: req.integrity,
                keepalive: req.keepalive, signal: req.signal
              });
            }
          }

          // Direct image in Request body
          let newBody = null;
          let entities = [];
          
          if (/^image\//i.test(ct)) {
            const blob = await req.clone().blob();
            const result = await redactBlob(blob);
            if (result.changed) {
              newBody = result.blob;
              entities = result.entities;
            }
          } else {
            const ab = await req.clone().arrayBuffer();
            const mime = sniffMime(ab);
            
            if (mime) {
              const blob = new Blob([ab], { type: mime });
              const result = await redactBlob(blob);
              
              if (result.changed) {
                newBody = await result.blob.arrayBuffer();
                entities = result.entities;
              }
            }
          }

          if (newBody) {
            headers.delete('Content-MD5');
            headers.delete('content-md5');
            
            const previewBlob = newBody instanceof ArrayBuffer ? 
              new Blob([newBody]) : newBody;
            showImagePreview(entities, previewBlob);
            
            return ORIG_fetch.call(this, url, {
              method, headers, body: newBody,
              mode: req.mode, credentials: req.credentials, cache: req.cache,
              redirect: req.redirect, referrer: req.referrer,
              referrerPolicy: req.referrerPolicy, integrity: req.integrity,
              keepalive: req.keepalive, signal: req.signal
            });
          }
        }

        // Handle string URL + init object
        const url = (typeof input === 'string') ? input : (input && input.url);

        // FormData in init.body
        if (init && init.body instanceof FormData) {
          const result = await redactFormData(init.body);
          
          if (result.any) {
            const newHeaders = new Headers(init.headers || {});
            newHeaders.delete('Content-MD5');
            newHeaders.delete('content-md5');
            
            init = Object.assign({}, init, { headers: newHeaders, body: result.fd });
            
            if (result.imageURL) {
              const previewBlob = await fetch(result.imageURL).then(r => r.blob());
              showImagePreview(result.entities, previewBlob);
            }
          }
        }
        // Blob/ArrayBuffer in init.body
        else if (init && init.body && typeof init.body !== 'string') {
          const body = init.body;
          let blob = null;
          let ab = null;

          if (body instanceof Blob && /^image\//i.test(body.type)) {
            blob = body;
          } else if ((body instanceof ArrayBuffer) || 
                     (window.ArrayBuffer && ArrayBuffer.isView && ArrayBuffer.isView(body))) {
            ab = body instanceof ArrayBuffer ? body : body.buffer;
            const mime = sniffMime(ab);
            if (mime) blob = new Blob([ab], { type: mime });
          }

          if (blob) {
            const result = await redactBlob(blob);
            
            if (result.changed) {
              const newHeaders = new Headers(init.headers || {});
              newHeaders.delete('Content-MD5');
              newHeaders.delete('content-md5');
              
              const finalBody = ab ? await result.blob.arrayBuffer() : result.blob;
              init = Object.assign({}, init, { headers: newHeaders, body: finalBody });
              
              showImagePreview(result.entities, result.blob);
            }
          }
        }

        // JSON text sanitization
        const ct = getContentType(init && init.headers);
        if (isGenesysUrl(url) && init && /post/i.test(String(init.method || 'POST')) &&
            typeof init.body === 'string' && /application\/json/i.test(ct)) {
          const payload = JSON.parse(init.body);
          const sanitized = await sanitizePayload(payload);
          if (sanitized.modified) {
            init.body = JSON.stringify(payload);
          }
        }

      } catch (e) {
        console.warn('[Fetch Interceptor]', e);
      }

      return ORIG_fetch.apply(this, arguments);
    };
  }

  // ============ XHR INTERCEPTOR ============
  function enableXHRInterception() {
    const ORIG_open = XMLHttpRequest.prototype.open;
    const ORIG_send = XMLHttpRequest.prototype.send;
    const ORIG_setHeader = XMLHttpRequest.prototype.setRequestHeader;

    XMLHttpRequest.prototype.open = function(method, url) {
      this.__g_url = url;
      this.__g_method = method;
      this.__g_ct = '';
      this.__g_headers = {};
      return ORIG_open.apply(this, arguments);
    };

    XMLHttpRequest.prototype.setRequestHeader = function(key, value) {
      this.__g_headers[String(key)] = value;
      if (String(key).toLowerCase() === 'content-type') {
        this.__g_ct = String(value || '');
      }
      return ORIG_setHeader.apply(this, arguments);
    };

    XMLHttpRequest.prototype.send = function(body) {
      const self = this;

      if (/post|put/i.test(String(this.__g_method || 'POST'))) {
        (async () => {
          try {
            // FormData
            if (body instanceof FormData) {
              const result = await redactFormData(body);
              
              if (result.any) {
                delete self.__g_headers['Content-MD5'];
                delete self.__g_headers['content-md5'];
                
                if (result.imageURL) {
                  const previewBlob = await fetch(result.imageURL).then(r => r.blob());
                  showImagePreview(result.entities, previewBlob);
                }
                
                return ORIG_send.call(self, result.fd);
              }
            }

            // Blob/ArrayBuffer
            if (body && typeof body !== 'string') {
              let blob = null;

              if (body instanceof Blob && /^image\//i.test(body.type)) {
                blob = body;
              } else if ((body instanceof ArrayBuffer) || 
                         (window.ArrayBuffer && ArrayBuffer.isView && ArrayBuffer.isView(body))) {
                const ab = body instanceof ArrayBuffer ? body : body.buffer;
                const mime = self.__g_ct ? self.__g_ct : sniffMime(ab);
                
                if (mime && /^image\//i.test(mime)) {
                  blob = new Blob([ab], { type: mime });
                }
              }

              if (blob) {
                const result = await redactBlob(blob);
                
                if (result.changed) {
                  delete self.__g_headers['Content-MD5'];
                  delete self.__g_headers['content-md5'];
                  showImagePreview(result.entities, result.blob);
                  
                  const finalBody = (body instanceof Blob) ? 
                    result.blob : await result.blob.arrayBuffer();
                  return ORIG_send.call(self, finalBody);
                }
              }
            }

            // JSON
            if (isGenesysUrl(self.__g_url) && typeof body === 'string' && 
                /application\/json/i.test(self.__g_ct || '')) {
              let payload = null;
              try { payload = JSON.parse(body); } catch (e) {}
              
              if (payload) {
                const sanitized = await sanitizePayload(payload);
                return ORIG_send.call(self, sanitized.modified ? JSON.stringify(payload) : body);
              }
            }

            return ORIG_send.call(self, body);
            
          } catch (err) {
            console.warn('[XHR Interceptor]', err);
            return ORIG_send.call(self, body);
          }
        })();
        return;
      }

      return ORIG_send.call(this, body);
    };
  }

  // ============ WEBSOCKET INTERCEPTOR ============
  function enableWebSocketInterception() {
    const ORIG_WSSend = window.WebSocket && window.WebSocket.prototype ? 
      window.WebSocket.prototype.send : null;

    if (ORIG_WSSend) {
      window.WebSocket.prototype.send = function(data) {
        const self = this;

        try {
          const url = this.url || '';
          
          if (isGenesysUrl(url) && typeof data === 'string' && data.trim().startsWith('{')) {
            let obj = null;
            try { obj = JSON.parse(data); } catch (e) {}

            if (obj) {
              (async () => {
                await sanitizePayload(obj);
                ORIG_WSSend.call(self, JSON.stringify(obj));
              })();
              return;
            }
          }
        } catch (e) {
          console.warn('[WebSocket Interceptor]', e);
        }

        return ORIG_WSSend.call(this, data);
      };
    }
  }

  // ============ OFF MODE (SPY ONLY) ============
  function enableOffMode() {
    const ORIG_fetch = window.fetch;

    window.fetch = async function(input, init) {
      try {
        const url = (typeof input === 'string') ? input : (input && input.url);
        const ct = getContentType(init && init.headers);

        if (isGenesysUrl(url) && init && /post/i.test(String(init.method || 'POST')) &&
            typeof init.body === 'string' && /application\/json/i.test(ct)) {
          try {
            const payload = JSON.parse(init.body);
            const text = extractFirstText(payload);
            if (text) updateOffUI(text);
          } catch (e) {}
        }
      } catch (e) {}

      return ORIG_fetch.apply(this, arguments);
    };

    const ORIG_open = XMLHttpRequest.prototype.open;
    const ORIG_send = XMLHttpRequest.prototype.send;
    const ORIG_setHeader = XMLHttpRequest.prototype.setRequestHeader;

    XMLHttpRequest.prototype.open = function(method, url) {
      this.__g_url = url;
      this.__g_method = method;
      this.__g_ct = '';
      return ORIG_open.apply(this, arguments);
    };

    XMLHttpRequest.prototype.setRequestHeader = function(key, value) {
      if (String(key).toLowerCase() === 'content-type') {
        this.__g_ct = String(value || '');
      }
      return ORIG_setHeader.apply(this, arguments);
    };

    XMLHttpRequest.prototype.send = function(body) {
      try {
        if (isGenesysUrl(this.__g_url) && /post/i.test(String(this.__g_method || 'POST')) &&
            typeof body === 'string' && /application\/json/i.test(this.__g_ct || '')) {
          try {
            const payload = JSON.parse(body);
            const text = extractFirstText(payload);
            if (text) updateOffUI(text);
          } catch (e) {}
        }
      } catch (e) {}

      return ORIG_send.call(this, body);
    };
  }

  function restoreOriginals() {
    location.reload();
  }

  // ============ INITIALIZATION ============
  
  // Enable full interception on load
  enableFetchInterception();
  enableXHRInterception();
  enableWebSocketInterception();

  // Toggle button
  addon.toggle.addEventListener('click', function() {
    coachOn = !coachOn;
    addon.toggle.textContent = coachOn ? 'ON' : 'OFF';
    addon.toggle.setAttribute('aria-pressed', String(coachOn));
    clearUI();

    if (!coachOn) {
      enableOffMode();
      updateOffUI('');
    } else {
      restoreOriginals();
    }
  });

  // Genesys Messenger events
  (function waitForGenesys() {
    if (typeof window.Genesys !== 'function') {
      return setTimeout(waitForGenesys, 300);
    }

    window.Genesys('subscribe', 'Messenger.opened', function() {
      isOpen = true;
      openAddon();
    });

    window.Genesys('subscribe', 'Messenger.closed', function() {
      isOpen = false;
      closeAddon();
    });
  })();

  // Start with addon closed
  closeAddon();

})();

// --- Backward compatibility aliases (do not remove until all clients updated) ---
try {
  if (typeof window.__guardrails_update_ui !== 'undefined') window.__gurdial_update_ui = window.__guardrails_update_ui;
  if (typeof window.__guardrails_is_guard_on !== 'undefined') window.__gurdial_is_guard_on = window.__guardrails_is_guard_on;
} catch(e) { console.warn('Compat alias wiring failed', e); }
