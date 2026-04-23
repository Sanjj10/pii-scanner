from flask import Flask, request, jsonify, render_template_string
import re, os

# ── Optional OCR support ───────────────────────────────────────────────────────
try:
    import pytesseract
    from PIL import Image
    pytesseract.pytesseract.tesseract_cmd = r'/opt/homebrew/bin/tesseract'
    try:
        from pillow_heif import register_heif_opener
        register_heif_opener()
    except ImportError:
        pass  # HEIC won't work but JPG/PNG still will
    OCR_AVAILABLE = True
except ImportError:
    OCR_AVAILABLE = False

app = Flask(__name__)

# ═══════════════════════════════════════════════════════════════════════════════
#  PII VALIDATOR  —  v4.0  (Text + Image / OCR)
# ═══════════════════════════════════════════════════════════════════════════════

class PIIValidator:

    # ── 1. VERHOEFF TABLES (Aadhaar) ──────────────────────────────────────────
    _V_D = [
        [0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],
        [3,4,0,1,2,8,9,5,6,7],[4,0,1,2,3,9,5,6,7,8],[5,9,8,7,6,0,4,3,2,1],
        [6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],[8,7,6,5,9,3,2,1,0,4],
        [9,8,7,6,5,4,3,2,1,0]
    ]
    _V_P = [
        [0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],
        [8,9,1,6,0,4,3,5,2,7],[9,4,5,3,1,2,6,8,7,0],[4,2,8,6,5,7,3,9,0,1],
        [2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]
    ]

    # ── 2. PAN NFA — valid 4th-char states ────────────────────────────────────
    _PAN_HOLDER = {
        'P': 'Individual', 'C': 'Company',  'H': 'HUF',
        'F': 'Firm',       'A': 'AOP',      'T': 'Trust',
        'B': 'BOI',        'L': 'Local Auth','G': 'Government'
    }
    _PAN_NFA_PATTERNS = {
        'P': re.compile(r'^[A-Z]{3}P[A-Z]\d{4}[A-Z]$'),
        'C': re.compile(r'^[A-Z]{3}C[A-Z]\d{4}[A-Z]$'),
        'H': re.compile(r'^[A-Z]{3}H[A-Z]\d{4}[A-Z]$'),
        'F': re.compile(r'^[A-Z]{3}F[A-Z]\d{4}[A-Z]$'),
        'A': re.compile(r'^[A-Z]{3}A[A-Z]\d{4}[A-Z]$'),
        'T': re.compile(r'^[A-Z]{3}T[A-Z]\d{4}[A-Z]$'),
        'B': re.compile(r'^[A-Z]{3}B[A-Z]\d{4}[A-Z]$'),
        'L': re.compile(r'^[A-Z]{3}L[A-Z]\d{4}[A-Z]$'),
        'G': re.compile(r'^[A-Z]{3}G[A-Z]\d{4}[A-Z]$'),
    }

    # ── 3. PASSPORT — ICAO MRZ check-digit weights ────────────────────────────
    _ICAO_WEIGHTS = [7, 3, 1]
    _ICAO_CHAR_MAP = {c: i for i, c in enumerate('0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ<')}
    _PASSPORT_TYPE = {'M': 'Machine Readable', 'K': 'Official', 'D': 'Diplomatic', 'L': 'Laissez-passer'}

    # ── 4. VOTER ID — Trie of valid state prefix codes ─────────────────────────
    _VOTER_TRIE = {
        'AP':True,'AR':True,'AS':True,'BR':True,'CG':True,'GA':True,'GJ':True,
        'HR':True,'HP':True,'JH':True,'KA':True,'KL':True,'MP':True,'MH':True,
        'MN':True,'ML':True,'MZ':True,'NL':True,'OD':True,'PB':True,'RJ':True,
        'SK':True,'TN':True,'TG':True,'TR':True,'UP':True,'UK':True,'WB':True,
        'AN':True,'CH':True,'DN':True,'DD':True,'DL':True,'JK':True,'LA':True,
        'LD':True,'PY':True,'AAP':True,'ABN':True,
    }

    # ── 5. DRIVING LICENSE — RTO state codes trie + year embedding ────────────
    _RTO_CODES = {
        'AN','AP','AR','AS','BR','CG','CH','DD','DL','DN',
        'GA','GJ','HP','HR','JH','JK','KA','KL','LA','LD',
        'MH','ML','MN','MP','MZ','NL','OD','PB','PY','RJ',
        'SK','TG','TN','TR','UK','UP','WB'
    }

    # ─────────────────────────────────────────────────────────────────────────
    def _verhoeff(self, number: str) -> bool:
        c = 0
        for i, digit in enumerate(reversed([int(x) for x in number])):
            c = self._V_D[c][self._V_P[i % 8][digit]]
        return c == 0

    def _icao_check_digit(self, field: str) -> int:
        total = 0
        for i, ch in enumerate(field.upper()):
            val = self._ICAO_CHAR_MAP.get(ch, 0)
            total += val * self._ICAO_WEIGHTS[i % 3]
        return total % 10

    def _luhn(self, number: str) -> bool:
        digits = [int(d) for d in reversed(number)]
        total = 0
        for i, d in enumerate(digits):
            if i % 2 == 1:
                d *= 2
                if d > 9:
                    d -= 9
            total += d
        return total % 10 == 0

    def _trie_lookup(self, trie: dict, key: str) -> bool:
        return key in trie

    # ─────────────────────────────────────────────────────────────────────────
    def validate(self, raw_val: str) -> dict:
        """Core validator — used by both text endpoint and OCR pipeline."""
        val = "".join(raw_val.split()).replace("-", "").upper()
        n   = len(val)

        # ── 1. AADHAAR — Verhoeff checksum ────────────────────────────────────
        if n == 12 and val.isdigit():
            if val[0] in ('0', '1'):
                return {"type": "Aadhaar", "status": "Invalid",
                        "algo": "Verhoeff (Dihedral Group D5)",
                        "detail": "First digit cannot be 0 or 1"}
            ok = self._verhoeff(val)
            return {"type": "Aadhaar",
                    "status": "Valid" if ok else "Invalid",
                    "algo": "Verhoeff (Dihedral Group D5)",
                    "detail": f"Checksum {'passed ✓' if ok else 'failed ✗'} | Starts with {val[0]}"}

        # ── 2. PAN CARD — NFA (parallel regex paths per holder type) ──────────
        if n == 10 and val[:5].isalpha() and val[5:9].isdigit() and val[9].isalpha():
            fourth = val[3]
            if fourth in self._PAN_NFA_PATTERNS:
                pattern = self._PAN_NFA_PATTERNS[fourth]
                if pattern.match(val):
                    holder = self._PAN_HOLDER[fourth]
                    return {"type": "PAN Card", "status": "Valid",
                            "algo": f"NFA — Path: {fourth} → {holder}",
                            "detail": f"Matched NFA branch for holder type '{holder}'"}
            return {"type": "PAN Card", "status": "Invalid",
                    "algo": "NFA — No valid path accepted",
                    "detail": f"4th char '{fourth}' not in any NFA accepting state"}

        # ── 3. PASSPORT — ICAO MRZ Check Digit ────────────────────────────────
        if n == 8 and val[0].isalpha() and val[1:].isdigit():
            ptype = val[0]
            serial = val[1:7]
            declared_check = int(val[7])
            computed_check = self._icao_check_digit(serial)
            if ptype not in self._PASSPORT_TYPE:
                return {"type": "Passport", "status": "Invalid",
                        "algo": "ICAO MRZ Check Digit (Doc 9303)",
                        "detail": f"Type letter '{ptype}' not valid. Must be M, K, D, or L"}
            if declared_check == computed_check:
                return {"type": "Passport", "status": "Valid",
                        "algo": "ICAO MRZ Check Digit (Doc 9303)",
                        "detail": f"Type: {self._PASSPORT_TYPE[ptype]} | Check digit {computed_check} ✓"}
            return {"type": "Passport", "status": "Invalid",
                    "algo": "ICAO MRZ Check Digit (Doc 9303)",
                    "detail": f"Check digit mismatch — expected {computed_check}, got {declared_check}"}

        # ── 4. VOTER ID — Trie Prefix Lookup ──────────────────────────────────
        if n == 10 and val[:3].isalpha() and val[3:].isdigit():
            prefix2 = val[:2]
            prefix3 = val[:3]
            if self._trie_lookup(self._VOTER_TRIE, prefix2) or self._trie_lookup(self._VOTER_TRIE, prefix3):
                return {"type": "Voter ID", "status": "Valid",
                        "algo": "Trie Prefix Lookup (ECI State Codes)",
                        "detail": f"State code '{prefix2}' found in ECI trie"}
            return {"type": "Voter ID", "status": "Invalid",
                    "algo": "Trie Prefix Lookup (ECI State Codes)",
                    "detail": f"Prefix '{prefix2}' not a recognized ECI state code"}

        # ── 5. DRIVING LICENSE — RTO Trie + Year Embedding ────────────────────
        if n == 15 and val[:2].isalpha() and val[2:].isdigit():
            state_code = val[:2]
            year_embed = val[4:8]
            rto_valid  = state_code in self._RTO_CODES
            year_valid = 1980 <= int(year_embed) <= 2025 if year_embed.isdigit() else False
            if not rto_valid:
                return {"type": "Driving License", "status": "Invalid",
                        "algo": "RTO Trie + Date Embedding",
                        "detail": f"State code '{state_code}' not in RTO trie"}
            if not year_valid:
                return {"type": "Driving License", "status": "Invalid",
                        "algo": "RTO Trie + Date Embedding",
                        "detail": f"Embedded year '{year_embed}' out of valid range (1980–2025)"}
            return {"type": "Driving License", "status": "Valid",
                    "algo": "RTO Trie + Date Embedding",
                    "detail": f"RTO: {state_code} | Issue year: {year_embed}"}

        # ── 6. CREDIT / DEBIT CARD — Luhn Algorithm ───────────────────────────
        if val.isdigit():
            if val.startswith('4') and n in (13, 16):
                ok = self._luhn(val)
                return {"type": "Visa", "status": "Valid" if ok else "Invalid",
                        "algo": "Luhn Algorithm (ISO/IEC 7812)",
                        "detail": f"Mod-10 {'passed ✓' if ok else 'failed ✗'} | BIN: {val[:6]} | Length: {n}"}
            if re.match(r'^5[1-5]', val) and n == 16:
                ok = self._luhn(val)
                return {"type": "MasterCard", "status": "Valid" if ok else "Invalid",
                        "algo": "Luhn Algorithm (ISO/IEC 7812)",
                        "detail": f"Mod-10 {'passed ✓' if ok else 'failed ✗'} | BIN: {val[:6]} | Length: {n}"}
            if re.match(r'^3[47]', val) and n == 15:
                ok = self._luhn(val)
                return {"type": "American Express", "status": "Valid" if ok else "Invalid",
                        "algo": "Luhn Algorithm (ISO/IEC 7812)",
                        "detail": f"Mod-10 {'passed ✓' if ok else 'failed ✗'} | BIN: {val[:6]} | Length: {n}"}

        return {"type": "Unknown", "status": "Error", "algo": "N/A", "detail": "No pattern matched"}

    # ─────────────────────────────────────────────────────────────────────────
    def _preprocess_variants(self, img_path: str):
        """
        Yield several preprocessed PIL images to maximise OCR recall.
        Tesseract works best on high-contrast, upright, grey/binary images.
        """
        from PIL import ImageFilter, ImageEnhance, ImageOps
        base = Image.open(img_path).convert("RGB")

        # Scale up small images — Tesseract likes ≥ 300 dpi equivalents
        w, h = base.size
        if max(w, h) < 1200:
            scale = 1200 / max(w, h)
            base = base.resize((int(w * scale), int(h * scale)), Image.LANCZOS)

        grey = base.convert("L")

        # Variant 1: plain greyscale
        yield grey

        # Variant 2: contrast boost
        yield ImageEnhance.Contrast(grey).enhance(2.5)

        # Variant 3: sharpened
        yield grey.filter(ImageFilter.SHARPEN)

        # Variant 4: binarised (Otsu-style via point threshold)
        yield grey.point(lambda p: 255 if p > 140 else 0)

        # Variant 5: inverted binary (white text on dark background)
        yield ImageOps.invert(grey).point(lambda p: 255 if p > 140 else 0)

    def scan_image(self, img_path: str) -> dict:
        """
        Multi-pass OCR pipeline:
          1. Preprocess image in several ways (greyscale, contrast, binary, …)
          2. Run Tesseract with multiple PSM modes on each variant
          3. Collect all alphanumeric token candidates
          4. Also build composite tokens by joining adjacent OCR words
             (handles Aadhaar split as '1234 5678 9012')
          5. Validate each candidate with the full algorithm suite
        """
        if not OCR_AVAILABLE:
            return {"type": "Error", "status": "Error", "algo": "OCR",
                    "detail": "pytesseract / Pillow not installed. Run: pip install pytesseract pillow"}

        # PSM modes: 6 = uniform block, 11 = sparse text, 3 = auto
        psm_modes = ['--psm 6', '--psm 11', '--psm 3']
        all_texts = []

        try:
            for img_variant in self._preprocess_variants(img_path):
                for psm in psm_modes:
                    raw = pytesseract.image_to_string(img_variant, config=psm)
                    all_texts.append(raw.upper())
        except Exception as e:
            return {"type": "Error", "status": "Error", "algo": "OCR",
                    "detail": f"OCR error: {e}"}

        # ── OCR confusion-character correction ─────────────────────────────────────────────────────
        # For purely-numeric IDs (Aadhaar): letter→digit substitutions
        _digit_fix = str.maketrans('OIlSBGZAT', '011582620')

        def corrected_variants(token: str):
            """Yield the original token + common OCR-error-corrected versions."""
            yield token
            # All-digit target: fix O→0, I/l→1, S→5, B→8, G→6, Z→2, A→4, T→7
            numeric_attempt = token.translate(_digit_fix)
            if numeric_attempt != token:
                yield numeric_attempt
            # For PAN-style: fix 0→O, 1→I in letter positions
            if len(token) == 10:
                chars = list(token)
                for idx in [0, 1, 2, 3, 4, 9]:
                    if chars[idx] == '0': chars[idx] = 'O'
                    elif chars[idx] == '1': chars[idx] = 'I'
                pan_attempt = "".join(chars)
                if pan_attempt != token:
                    yield pan_attempt

        # Collect individual token candidates (6–16 chars)
        candidates = []
        seen = set()
        for text in all_texts:
            tokens = re.findall(r'[A-Z0-9]{6,16}', text)
            for t in tokens:
                if t not in seen:
                    seen.add(t)
                    candidates.append(t)

            # Build composite tokens: join 2–4 adjacent short tokens
            # Covers Aadhaar "2345 6789 0123" → "234567890123"
            words = re.findall(r'[A-Z0-9]+', text)
            for window in range(2, 5):
                for i in range(len(words) - window + 1):
                    merged = "".join(words[i:i+window])
                    if 8 <= len(merged) <= 16 and merged not in seen:
                        seen.add(merged)
                        candidates.append(merged)

        # Validate — try each candidate + its OCR-corrected variants
        for word in candidates:
            for variant in corrected_variants(word):
                result = self.validate(variant)
                if result["status"] == "Valid":
                    result["algo"] = f"OCR + {result['algo']}"
                    result["ocr_extracted"] = variant
                    if variant != word:
                        result["ocr_corrected_from"] = word
                    return result

        return {"type": "Unknown", "status": "Not Found",
                "algo": "OCR Exhausted",
                "detail": f"Scanned {len(candidates)} candidates across {len(psm_modes)} PSM modes, none matched",
                "ocr_candidates": candidates[:15]}


# ─────────────────────────────────────────────────────────────────────────────
validator = PIIValidator()

# ── Routes ────────────────────────────────────────────────────────────────────
@app.route('/')
def index():
    return render_template_string(INLINE_HTML)

@app.route('/validate', methods=['POST'])
def validate():
    data   = request.get_json(force=True)
    doc    = data.get('document_string', '')
    result = validator.validate(doc)
    return jsonify(result)

@app.route('/upload', methods=['POST'])
def upload():
    if 'file' not in request.files:
        return jsonify({"type": "Error", "status": "Error", "algo": "N/A",
                        "detail": "No file part in request"}), 400
    file = request.files['file']
    if file.filename == '':
        return jsonify({"type": "Error", "status": "Error", "algo": "N/A",
                        "detail": "No file selected"}), 400
    tmp_path = "scan_temp.png"
    file.save(tmp_path)
    result = validator.scan_image(tmp_path)
    if os.path.exists(tmp_path):
        os.remove(tmp_path)
    return jsonify(result)


# ── Inline HTML (single-file, no templates/ folder needed) ───────────────────
INLINE_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>PII Scanner v4</title>
<link href="https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Syne:wght@700;800&display=swap" rel="stylesheet">
<style>
  :root{--bg:#0a0c0f;--panel:#111318;--border:#1e2229;--accent:#e63946;--accent2:#00f5d4;--text:#c9d1d9;--dim:#4a5568;--green:#39d353;--yellow:#f0c040}
  *{box-sizing:border-box;margin:0;padding:0}
  body{background:var(--bg);color:var(--text);font-family:'Share Tech Mono',monospace;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:2rem;overflow-x:hidden}
  body::before{content:'';position:fixed;inset:0;background:repeating-linear-gradient(0deg,transparent,transparent 2px,rgba(0,0,0,.07) 2px,rgba(0,0,0,.07) 4px);pointer-events:none;z-index:100}
  .container{width:100%;max-width:680px;position:relative}
  .corner{position:absolute;width:18px;height:18px;border-color:var(--accent);border-style:solid}
  .corner.tl{top:-8px;left:-8px;border-width:2px 0 0 2px}.corner.tr{top:-8px;right:-8px;border-width:2px 2px 0 0}
  .corner.bl{bottom:-8px;left:-8px;border-width:0 0 2px 2px}.corner.br{bottom:-8px;right:-8px;border-width:0 2px 2px 0}
  .card{background:var(--panel);border:1px solid var(--border);border-radius:4px;padding:2.5rem;position:relative}
  .header{display:flex;align-items:center;gap:1rem;margin-bottom:2rem;padding-bottom:1.2rem;border-bottom:1px solid var(--border)}
  .logo{width:40px;height:40px;background:var(--accent);border-radius:3px;display:flex;align-items:center;justify-content:center;font-size:1.1rem;font-family:'Syne',sans-serif;font-weight:800;color:white;flex-shrink:0}
  h1{font-family:'Syne',sans-serif;font-weight:800;font-size:1.3rem;color:white;letter-spacing:.05em;text-transform:uppercase}
  .subtitle{font-size:.6rem;color:var(--dim);letter-spacing:.1em;margin-top:2px}
  .status-dot{margin-left:auto;display:flex;align-items:center;gap:6px;font-size:.7rem;color:var(--green);letter-spacing:.08em}
  .dot{width:7px;height:7px;background:var(--green);border-radius:50%;animation:blink 2s infinite}
  @keyframes blink{0%,100%{opacity:1}50%{opacity:.2}}

  /* ── Tabs ── */
  .tabs{display:flex;gap:0;margin-bottom:1.5rem;border:1px solid var(--border);border-radius:3px;overflow:hidden}
  .tab{flex:1;padding:.65rem 1rem;font-family:'Syne',sans-serif;font-weight:700;font-size:.75rem;letter-spacing:.1em;text-transform:uppercase;text-align:center;cursor:pointer;color:var(--dim);background:transparent;border:none;transition:background .15s,color .15s}
  .tab.active{background:var(--accent);color:white}
  .tab:not(.active):hover{background:rgba(255,255,255,.04);color:var(--text)}

  /* ── Panels ── */
  .panel{display:none}.panel.active{display:block}

  /* ── Text input ── */
  .input-row{display:flex;gap:10px;margin-bottom:1.5rem}
  input[type=text]{flex:1;background:#0d0f13;border:1px solid var(--border);border-radius:3px;padding:.85rem 1rem;color:var(--accent2);font-family:'Share Tech Mono',monospace;font-size:1rem;outline:none;transition:border-color .2s;letter-spacing:.08em}
  input[type=text]::placeholder{color:var(--dim)}
  input[type=text]:focus{border-color:var(--accent)}
  button.scan-btn{background:var(--accent);color:white;border:none;border-radius:3px;padding:0 1.4rem;font-family:'Syne',sans-serif;font-weight:700;font-size:.85rem;letter-spacing:.08em;text-transform:uppercase;cursor:pointer;transition:background .15s,transform .1s}
  button.scan-btn:hover{background:#ff1e2d}button.scan-btn:active{transform:scale(.97)}

  /* ── Drop zone ── */
  .dropzone{border:2px dashed var(--border);border-radius:4px;padding:2.5rem 1.5rem;text-align:center;cursor:pointer;transition:border-color .2s,background .2s;margin-bottom:1.5rem;position:relative}
  .dropzone:hover,.dropzone.drag-over{border-color:var(--accent2);background:rgba(0,245,212,.04)}
  .dropzone input[type=file]{position:absolute;inset:0;opacity:0;cursor:pointer;width:100%;height:100%}
  .dropzone-icon{font-size:2rem;margin-bottom:.5rem;opacity:.5}
  .dropzone-text{color:var(--dim);font-size:.75rem;letter-spacing:.08em}
  .dropzone-hint{font-size:.65rem;color:var(--dim);margin-top:.3rem;opacity:.6}
  .file-chosen{color:var(--accent2);font-size:.8rem;margin-top:.6rem;min-height:1.2em}
  .upload-btn{width:100%;margin-top:.8rem;background:var(--accent);color:white;border:none;border-radius:3px;padding:.75rem;font-family:'Syne',sans-serif;font-weight:700;font-size:.85rem;letter-spacing:.08em;text-transform:uppercase;cursor:pointer;transition:background .15s,transform .1s}
  .upload-btn:hover{background:#ff1e2d}.upload-btn:active{transform:scale(.97)}
  .upload-btn:disabled{opacity:.4;cursor:not-allowed}

  /* ── Output ── */
  .output{background:#0d0f13;border:1px solid var(--border);border-radius:3px;padding:1.4rem 1.6rem;min-height:145px;font-size:.82rem;line-height:1.9;position:relative}
  .output-header{font-size:.6rem;color:var(--dim);letter-spacing:.15em;text-transform:uppercase;margin-bottom:.8rem;display:flex;align-items:center;gap:8px}
  .output-header::after{content:'';flex:1;height:1px;background:var(--border)}
  .idle{color:var(--dim)}.scanning{color:var(--accent2)}
  .result-type{font-family:'Syne',sans-serif;font-weight:800;font-size:1.5rem;margin-bottom:.5rem;letter-spacing:.04em}
  .valid{color:var(--green)}.invalid{color:var(--accent)}.detected{color:var(--yellow)}.unknown{color:var(--dim)}
  .meta-row{display:flex;gap:.5rem;align-items:baseline}
  .meta-key{color:var(--dim);font-size:.7rem;letter-spacing:.12em;text-transform:uppercase;min-width:80px}
  .meta-val{color:var(--text)}.meta-detail{color:var(--dim);font-size:.75rem}
  .badge{display:inline-block;padding:1px 8px;border-radius:2px;font-size:.7rem;font-weight:bold;letter-spacing:.1em;text-transform:uppercase;margin-left:8px;vertical-align:middle}
  .badge-valid{background:rgba(57,211,83,.15);color:var(--green);border:1px solid rgba(57,211,83,.3)}
  .badge-invalid{background:rgba(230,57,70,.15);color:var(--accent);border:1px solid rgba(230,57,70,.3)}
  .badge-detected{background:rgba(240,192,64,.15);color:var(--yellow);border:1px solid rgba(240,192,64,.3)}

  /* ── Examples strip ── */
  .supported{margin-top:1.5rem;padding-top:1.2rem;border-top:1px solid var(--border)}
  .supported-title{font-size:.6rem;color:var(--dim);letter-spacing:.15em;text-transform:uppercase;margin-bottom:.7rem}
  .tags{display:flex;flex-wrap:wrap;gap:6px}
  .tag{font-size:.65rem;padding:2px 10px;border:1px solid var(--border);border-radius:2px;color:var(--dim);letter-spacing:.08em;cursor:pointer;transition:border-color .15s,color .15s}
  .tag:hover{border-color:var(--accent2);color:var(--accent2)}

  @keyframes scanline{0%{top:-10%}100%{top:110%}}
  .scan-anim::after{content:'';position:absolute;left:0;right:0;height:2px;background:linear-gradient(90deg,transparent,var(--accent2),transparent);animation:scanline .6s linear;opacity:.7}
</style>
</head>
<body>
<div class="container">
  <span class="corner tl"></span><span class="corner tr"></span>
  <span class="corner bl"></span><span class="corner br"></span>
  <div class="card">
    <div class="header">
      <div class="logo">PII</div>
      <div>
        <h1>Scanner Console</h1>
        <div class="subtitle">Indian Document Validator v4.0 — Text &amp; Image / OCR</div>
      </div>
      <div class="status-dot"><span class="dot"></span>ONLINE</div>
    </div>

    <!-- Tabs -->
    <div class="tabs">
      <button class="tab active" onclick="switchTab('text',this)">✎ Manual Input</button>
      <button class="tab" onclick="switchTab('image',this)">⬆ Image Upload (OCR)</button>
    </div>

    <!-- Panel: Text -->
    <div class="panel active" id="panel-text">
      <div class="input-row">
        <input type="text" id="inp" placeholder="Paste ID number here..." autocomplete="off" spellcheck="false" onkeydown="if(event.key==='Enter')scan()">
        <button class="scan-btn" onclick="scan()">Scan</button>
      </div>
    </div>

    <!-- Panel: Image -->
    <div class="panel" id="panel-image">
      <div class="dropzone" id="dropzone">
        <input type="file" id="file-input" accept="image/*" onchange="fileChosen(this)">
        <div class="dropzone-icon">🖼</div>
        <div class="dropzone-text">Drop an ID card image here, or click to browse</div>
        <div class="dropzone-hint">Supports JPG, PNG, WEBP, BMP, TIFF, HEIC</div>
        <div class="file-chosen" id="file-name"></div>
      </div>
      <button class="upload-btn" id="upload-btn" onclick="uploadScan()" disabled>Run OCR Scan</button>
    </div>

    <!-- Shared output -->
    <div class="output" id="out">
      <div class="output-header">Output</div>
      <span class="idle">// Awaiting input — choose a tab above</span>
    </div>

    <!-- Example quick-tests (text tab only) -->
    <div class="supported" id="examples-strip">
      <div class="supported-title">Quick Examples — click to test</div>
      <div class="tags">
        <span class="tag" onclick="tryExample('234123412346')">Aadhaar</span>
        <span class="tag" onclick="tryExample('ABCPF1234G')">PAN Card</span>
        <span class="tag" onclick="tryExample('M1234565')">Passport</span>
        <span class="tag" onclick="tryExample('KAA1234567')">Voter ID</span>
        <span class="tag" onclick="tryExample('KA0320190123456')">Driving License</span>
        <span class="tag" onclick="tryExample('4532015112830')">Visa (13)</span>
        <span class="tag" onclick="tryExample('4532015112830366')">Visa (16)</span>
        <span class="tag" onclick="tryExample('5425233430109903')">MasterCard</span>
        <span class="tag" onclick="tryExample('340000000000009')">Amex (34)</span>
        <span class="tag" onclick="tryExample('370000000000002')">Amex (37)</span>
      </div>
    </div>
  </div>
</div>

<script>
  // ── Tab switching ──────────────────────────────────────────────────────────
  function switchTab(name, btn) {
    document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
    document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
    btn.classList.add('active');
    document.getElementById('panel-' + name).classList.add('active');
    // Hide example tags on image tab
    document.getElementById('examples-strip').style.display = name === 'text' ? '' : 'none';
    resetOutput();
  }

  // ── Output helpers ─────────────────────────────────────────────────────────
  function sc(s){return s==="Valid"?"valid":s==="Invalid"?"invalid":s==="Detected"?"detected":"unknown"}
  function bc(s){return s==="Valid"?"badge-valid":s==="Invalid"?"badge-invalid":s==="Detected"?"badge-detected":""}

  function resetOutput() {
    document.getElementById('out').innerHTML =
      '<div class="output-header">Output</div><span class="idle">// Awaiting input</span>';
  }

  function renderResult(r, inputLabel) {
    const out = document.getElementById('out');
    out.innerHTML = `<div class="output-header">Output</div>
      <div class="result-type ${sc(r.status)}">${r.type}<span class="badge ${bc(r.status)}">${r.status}</span></div>
      <div class="meta-row"><span class="meta-key">Status</span><span class="meta-val">${r.status}</span></div>
      <div class="meta-row"><span class="meta-key">Algorithm</span><span class="meta-val">${r.algo}</span></div>
      <div class="meta-row"><span class="meta-key">Detail</span><span class="meta-detail">${r.detail}</span></div>
      ${r.ocr_extracted ? `<div class="meta-row"><span class="meta-key">Extracted</span><span class="meta-val" style="color:var(--accent2)">${r.ocr_extracted}</span></div>` : ''}
      ${inputLabel ? `<div class="meta-row"><span class="meta-key">Input</span><span class="meta-val" style="color:var(--dim)">${inputLabel}</span></div>` : ''}`;
  }

  // ── Text scan ─────────────────────────────────────────────────────────────
  async function scan() {
    const inp = document.getElementById('inp');
    const out = document.getElementById('out');
    const input = inp.value.trim();
    if (!input) {
      out.innerHTML = '<div class="output-header">Output</div><span class="idle">// No input provided</span>';
      return;
    }
    out.innerHTML = '<div class="output-header">Output</div><span class="scanning">// Running algorithm...</span>';
    out.classList.add('scan-anim');
    setTimeout(() => out.classList.remove('scan-anim'), 700);
    try {
      const res = await fetch('/validate', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({document_string: input})
      });
      const r = await res.json();
      renderResult(r, input.replace(/[\s\-]/g,'').toUpperCase());
    } catch(err) {
      out.innerHTML = '<p style="color:var(--accent)">[ERROR] Could not reach Flask server.</p>';
    }
  }

  function tryExample(val) {
    document.getElementById('inp').value = val;
    // Switch to text tab if needed
    document.querySelectorAll('.tab')[0].click();
    scan();
  }

  // ── Image / OCR scan ──────────────────────────────────────────────────────
  function fileChosen(input) {
    const name = input.files[0] ? input.files[0].name : '';
    document.getElementById('file-name').textContent = name ? '📎 ' + name : '';
    document.getElementById('upload-btn').disabled = !name;
  }

  // Drag-over styling
  const dz = document.getElementById('dropzone');
  dz.addEventListener('dragover', e => { e.preventDefault(); dz.classList.add('drag-over'); });
  dz.addEventListener('dragleave', () => dz.classList.remove('drag-over'));
  dz.addEventListener('drop', e => {
    e.preventDefault(); dz.classList.remove('drag-over');
    const dt = e.dataTransfer;
    if (dt.files.length) {
      document.getElementById('file-input').files = dt.files;
      fileChosen(document.getElementById('file-input'));
    }
  });

  async function uploadScan() {
    const fileInput = document.getElementById('file-input');
    const out = document.getElementById('out');
    if (!fileInput.files.length) return;
    out.innerHTML = '<div class="output-header">Output</div><span class="scanning">// OCR scanning image...</span>';
    out.classList.add('scan-anim');
    setTimeout(() => out.classList.remove('scan-anim'), 700);
    const formData = new FormData();
    formData.append('file', fileInput.files[0]);
    try {
      const res = await fetch('/upload', {method: 'POST', body: formData});
      const r = await res.json();
      renderResult(r, null);
    } catch(err) {
      out.innerHTML = '<p style="color:var(--accent)">[ERROR] Upload failed or server unreachable.</p>';
    }
  }
</script>
</body>
</html>"""


@app.route('/debug-ocr', methods=['POST'])
def debug_ocr():
    """Returns raw OCR text + all candidates — useful for tuning."""
    if not OCR_AVAILABLE:
        return jsonify({"error": "pytesseract not available"})
    if 'file' not in request.files:
        return jsonify({"error": "no file"}), 400
    file = request.files['file']
    tmp_path = "debug_temp.png"
    file.save(tmp_path)
    from PIL import ImageFilter, ImageEnhance, ImageOps
    base = Image.open(tmp_path).convert("RGB")
    w, h = base.size
    if max(w, h) < 1200:
        scale = 1200 / max(w, h)
        base = base.resize((int(w * scale), int(h * scale)), Image.LANCZOS)
    grey = base.convert("L")
    raw_text = pytesseract.image_to_string(grey, config='--psm 11').upper()
    candidates = re.findall(r'[A-Z0-9]{6,16}', raw_text)
    # merged
    words = re.findall(r'[A-Z0-9]+', raw_text)
    merged = []
    for window in range(2, 5):
        for i in range(len(words) - window + 1):
            m = "".join(words[i:i+window])
            if 8 <= len(m) <= 16:
                merged.append(m)
    if os.path.exists(tmp_path):
        os.remove(tmp_path)
    return jsonify({
        "raw_ocr_text": raw_text,
        "token_candidates": candidates,
        "merged_candidates": merged[:30]
    })


if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    print(f"\n  PII Scanner v4.0 running at  →  http://127.0.0.1:{port}\n")
    print("  Algorithms (Text):")
    print("   Aadhaar         → Verhoeff (Dihedral Group D5)")
    print("   PAN Card        → NFA (parallel regex paths per holder type)")
    print("   Passport        → ICAO MRZ Check Digit (Doc 9303)")
    print("   Voter ID        → Trie Prefix Lookup (ECI State Codes)")
    print("   Driving License → RTO Trie + Date Embedding")
    print("   Credit Card     → Luhn Algorithm (ISO/IEC 7812)")
    print("\n  OCR Pipeline (Image):")
    print("   Step 1: Tesseract OCR text extraction")
    print("   Step 2: Regex candidate extraction from raw text")
    print("   Step 3: Each candidate validated with above algorithms")
    print(f"\n  OCR available: {OCR_AVAILABLE}")
    if not OCR_AVAILABLE:
        print("  ⚠  Install OCR deps: pip install pytesseract pillow")
        print("     and Tesseract binary: brew install tesseract\n")
    app.run(debug=True, port=port)