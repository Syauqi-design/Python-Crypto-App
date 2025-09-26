"""
Flask_Crypto_WebApp.py
Single-file Flask web app implementing 6 classical ciphers with a simple GUI.
Requirements: Python 3.8+, Flask, numpy
Install: pip install flask numpy
Run: python Flask_Crypto_WebApp.py

Note: This starter focuses on "text mode" (A-Z alphabet handling) for the classical ciphers.
It also includes a simple file upload/download mode that encrypts file bytes using a
byte-wise Vigenere-like scheme (key repeated as bytes). If you want strict bytewise
implementations of each classic cipher (e.g. 256-byte substitution, 256-permutation,
or matrix operations on bytes), I can extend it.

This file renders HTML via render_template_string to keep everything in one file for easy testing.

"""
from flask import Flask, request, send_file, redirect, url_for, render_template_string, flash
import io
import numpy as np
import base64
import string

app = Flask(__name__)
app.secret_key = 'replace-with-a-secure-key'
ALPH = string.ascii_uppercase
ALPH_IDX = {c:i for i,c in enumerate(ALPH)}

# ------------------------ Helper utilities ------------------------

def clean_text_alpha(s):
    # keep only A-Z and uppercase
    return ''.join(ch for ch in s.upper() if ch in ALPH)

def group5(s):
    return ' '.join(s[i:i+5] for i in range(0, len(s), 5))

# ------------------------ Cipher implementations (text mode) ------------------------

def shift_encrypt(plaintext, k):
    s = clean_text_alpha(plaintext)
    out = ''.join(ALPH[(ALPH_IDX[ch]+k)%26] for ch in s)
    return out

def shift_decrypt(ciphertext, k):
    s = clean_text_alpha(ciphertext)
    out = ''.join(ALPH[(ALPH_IDX[ch]-k)%26] for ch in s)
    return out

# substitution: key is 26-letter permutation string mapping A->key[0], B->key[1], ...
def substitution_encrypt(plaintext, key):
    key = key.upper()
    if len(key) != 26 or set(key)!=set(ALPH):
        raise ValueError('Substitution key must be 26 unique uppercase letters A-Z')
    mp = {ALPH[i]: key[i] for i in range(26)}
    s = clean_text_alpha(plaintext)
    return ''.join(mp[ch] for ch in s)

def substitution_decrypt(ciphertext, key):
    key = key.upper()
    if len(key) != 26 or set(key)!=set(ALPH):
        raise ValueError('Substitution key must be 26 unique uppercase letters A-Z')
    inv = {key[i]: ALPH[i] for i in range(26)}
    s = clean_text_alpha(ciphertext)
    return ''.join(inv[ch] for ch in s)

# Affine: E(x) = (a*x + b) mod 26. Need a invertible modulo 26 (gcd(a,26)=1)
from math import gcd

def affine_encrypt(plaintext, a, b):
    if gcd(a,26)!=1:
        raise ValueError('a must be coprime with 26')
    s = clean_text_alpha(plaintext)
    return ''.join(ALPH[(a*ALPH_IDX[ch] + b)%26] for ch in s)

def modinv(a, m):
    # modular inverse a^{-1} mod m, assume gcd==1
    a = a % m
    for x in range(1, m):
        if (a * x) % m == 1:
            return x
    raise ValueError('No modular inverse')

def affine_decrypt(ciphertext, a, b):
    if gcd(a,26)!=1:
        raise ValueError('a must be coprime with 26')
    ainv = modinv(a,26)
    s = clean_text_alpha(ciphertext)
    return ''.join(ALPH[(ainv*(ALPH_IDX[ch]-b))%26] for ch in s)

# Vigenere: key is letters, repeated; only letters encrypted
def vigenere_encrypt(plaintext, key):
    key = clean_text_alpha(key)
    if not key:
        raise ValueError('Empty key')
    s = clean_text_alpha(plaintext)
    out = []
    for i,ch in enumerate(s):
        k = ALPH_IDX[key[i % len(key)]]
        out.append(ALPH[(ALPH_IDX[ch] + k) % 26])
    return ''.join(out)

def vigenere_decrypt(ciphertext, key):
    key = clean_text_alpha(key)
    if not key:
        raise ValueError('Empty key')
    s = clean_text_alpha(ciphertext)
    out = []
    for i,ch in enumerate(s):
        k = ALPH_IDX[key[i % len(key)]]
        out.append(ALPH[(ALPH_IDX[ch] - k) % 26])
    return ''.join(out)

# Hill cipher: We'll implement 2x2 or 3x3 matrix encryption on blocks.
# Key: comma-separated integers representing an n x n matrix in row-major order.

def parse_matrix_key(keystr):
    parts = [int(x.strip()) for x in keystr.split(',') if x.strip()!='']
    # determine n
    L = len(parts)
    n = int(np.sqrt(L))
    if n*n != L:
        raise ValueError('Matrix key must contain n*n integers')
    mat = np.array(parts).reshape((n,n)) % 26
    return mat

def matrix_mod_inv(mat):
    # inverse modulo 26 using numpy for determinant and adjugate
    n = mat.shape[0]
    det = int(round(np.linalg.det(mat)))
    det = det % 26
    if gcd(det,26)!=1:
        raise ValueError('Matrix determinant not invertible modulo 26')
    det_inv = modinv(det,26)
    # compute adjugate
    cof = np.round(np.linalg.det(np.delete(np.delete(mat, i, axis=0), j, axis=1)) * ((-1)**(i+j))
                   for i in range(n) for j in range(n))
    # simpler approach: compute inverse over rationals and multiply by det, then take integer adjugate
    inv_float = np.linalg.inv(mat)
    adj = (np.round(inv_float * det)).astype(int)  # adjugate
    inv_mod = (det_inv * adj) % 26
    return inv_mod

def hill_encrypt(plaintext, keystr):
    mat = parse_matrix_key(keystr)
    n = mat.shape[0]
    s = clean_text_alpha(plaintext)
    # pad with X's
    pad_len = (-len(s)) % n
    s += 'X'*pad_len
    out = ''
    for i in range(0, len(s), n):
        block = np.array([ALPH_IDX[ch] for ch in s[i:i+n]])
        cblock = (mat.dot(block) % 26)
        out += ''.join(ALPH[int(x)] for x in cblock)
    return out

def hill_decrypt(ciphertext, keystr):
    mat = parse_matrix_key(keystr)
    n = mat.shape[0]
    # compute modular inverse of matrix
    det = int(round(np.linalg.det(mat))) % 26
    if gcd(det,26)!=1:
        raise ValueError('Matrix determinant not invertible modulo 26')
    det_inv = modinv(det,26)
    inv_float = np.linalg.inv(mat)
    adj = (np.round(inv_float * det)).astype(int)
    mat_inv = (det_inv * adj) % 26
    s = clean_text_alpha(ciphertext)
    out = ''
    for i in range(0, len(s), n):
        block = np.array([ALPH_IDX[ch] for ch in s[i:i+n]])
        pblock = (mat_inv.dot(block) % 26)
        out += ''.join(ALPH[int(x)] for x in pblock)
    return out

# Permutation cipher: user supplies a permutation of positions of length n.
# We'll do a simple block permutation: split plaintext into blocks of size n, and permute positions.

def parse_permutation(keystr):
    parts = [int(x.strip()) for x in keystr.split(',') if x.strip()!='']
    n = len(parts)
    if sorted(parts) != list(range(n)):
        raise ValueError('Permutation must be numbers 0..n-1 in some order (comma-separated)')
    return parts

def permutation_encrypt(plaintext, keystr):
    perm = parse_permutation(keystr)
    n = len(perm)
    s = clean_text_alpha(plaintext)
    pad_len = (-len(s)) % n
    s += 'X'*pad_len
    out = ''
    for i in range(0, len(s), n):
        block = list(s[i:i+n])
        cblock = ['']*n
        for idx, p in enumerate(perm):
            # position p in cipher gets plaintext char at idx
            cblock[p] = block[idx]
        out += ''.join(cblock)
    return out

def permutation_decrypt(ciphertext, keystr):
    perm = parse_permutation(keystr)
    n = len(perm)
    s = clean_text_alpha(ciphertext)
    out = ''
    for i in range(0, len(s), n):
        block = list(s[i:i+n])
        pblock = ['']*n
        for idx, p in enumerate(perm):
            # plaintext char at idx was placed at p in cipher
            pblock[idx] = block[p]
        out += ''.join(pblock)
    return out

# ---------------------- File mode (byte-wise simple Vigenere) ----------------------
# This implements a simple byte-wise encryption for arbitrary files by repeating the key bytes.
# It's a practical way to support "file arbitrary" encryption requirement.

def file_encrypt_bytes(data: bytes, key_bytes: bytes):
    if len(key_bytes)==0:
        raise ValueError('Key for file mode must be non-empty')
    out = bytearray()
    for i,b in enumerate(data):
        out.append((b + key_bytes[i % len(key_bytes)]) % 256)
    return bytes(out)

def file_decrypt_bytes(data: bytes, key_bytes: bytes):
    if len(key_bytes)==0:
        raise ValueError('Key for file mode must be non-empty')
    out = bytearray()
    for i,b in enumerate(data):
        out.append((b - key_bytes[i % len(key_bytes)]) % 256)
    return bytes(out)

# ----------------------- Flask routes and UI -----------------------

INDEX_HTML = '''
<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>CipherLock - Modern Cryptography Suite</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" rel="stylesheet">
    <link href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css" rel="stylesheet">
    <link href="https://fonts.googleapis.com/css2?family=Orbitron:wght@400;700;900&family=Inter:wght@300;400;500;600&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="{{ url_for('static', filename='styles.css') }}">
  </head>
  <body>
    <!-- Floating shapes for decoration -->
    <div class="floating-shapes">
      <i class="fas fa-shield-alt fa-3x shape"></i>
      <i class="fas fa-lock fa-2x shape"></i>
      <i class="fas fa-key fa-2x shape"></i>
    </div>

    <div class="container main-container">
      <div class="row justify-content-center w-100">
        <div class="col-lg-8 col-xl-6">
          <div class="main-card p-5">
            <h1 class="app-title">
              <i class="fas fa-shield-alt me-3"></i>
              CipherLock
            </h1>
            
            <form method="POST" enctype="multipart/form-data" action="/process" id="cipherForm">
              <div class="form-section">
                <label class="form-label">
                  <i class="fas fa-cog icon-wrapper"></i>
                  Select Mode
                </label>
                <select class="form-select" name="mode" id="modeSelect">
                  <option value="text">📝 Text Mode</option>
                  <option value="file">📁 File Mode</option>
                </select>
              </div>

              <div class="form-section">
                <label class="form-label">
                  <i class="fas fa-exchange-alt icon-wrapper"></i>
                  Operation
                </label>
                <select class="form-select" name="operation">
                  <option value="encrypt">🔒 Encrypt</option>
                  <option value="decrypt">🔓 Decrypt</option>
                </select>
              </div>

              <div class="form-section">
                <label class="form-label">
                  <i class="fas fa-puzzle-piece icon-wrapper"></i>
                  Cipher Algorithm
                </label>
                <select class="form-select" name="cipher" id="cipherSelect">
                  <option value="shift">🔄 Shift Cipher</option>
                  <option value="substitution">🔀 Substitution Cipher</option>
                  <option value="affine">🧮 Affine Cipher</option>
                  <option value="vigenere">📊 Vigenère Cipher</option>
                  <option value="hill">⛰️ Hill Cipher</option>
                  <option value="permutation">🎯 Permutation Cipher</option>
                </select>
              </div>

              <div class="form-section" id="textSection">
                <label class="form-label">
                  <i class="fas fa-file-alt icon-wrapper"></i>
                  Plaintext / Ciphertext
                </label>
                <textarea class="form-control" name="text" rows="4" placeholder="Enter your text here..."></textarea>
              </div>

              <div class="form-section" id="fileSection" style="display: none;">
                <label class="form-label">
                  <i class="fas fa-upload icon-wrapper"></i>
                  Upload File
                </label>
                <input class="form-control" type="file" name="file"/>
              </div>

              <div class="form-section">
                <label class="form-label">
                  <i class="fas fa-key icon-wrapper"></i>
                  Encryption Key
                </label>
                <input class="form-control" type="text" name="key" id="keyInput" placeholder="Enter key (format varies by cipher)"/>
                <small class="text-muted mt-1" id="keyHelp">Key format will be shown based on selected cipher</small>
              </div>

              <div class="form-section">
                <div class="form-check">
                  <input class="form-check-input" type="checkbox" name="group5" id="group5"/>
                  <label class="form-check-label" for="group5">
                    <i class="fas fa-layer-group me-2"></i>
                    Group output in blocks of 5 letters
                  </label>
                </div>
              </div>

              <div class="form-section">
                <button class="btn btn-run w-100" type="submit" id="submitBtn">
                  <i class="fas fa-rocket me-2"></i>
                  Execute Cipher
                </button>
              </div>
            </form>

            <div class="instruction-text">
              <i class="fas fa-info-circle me-2"></i>
              Use your browser's back button to return and try different configurations
            </div>
          </div>
        </div>
      </div>
    </div>

    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.bundle.min.js"></script>
    <script src="{{ url_for('static', filename='index_script.js') }}"></script>
    <script>
        // Cek pesan flash dari Flask untuk mereset tombol setelah download file
        {% with messages = get_flashed_messages() %}
            {% if messages %}
                {% for message in messages %}
                    if ("{{ message }}" === "file_success" || "{{ message }}" === "file_error") { 
                        // Tambahkan error check juga
                        resetSubmitButton(); 
                    }
                {% endfor %}
            {% endif %}
        {% endwith %}
    </script>

  </body>
</html>
'''

RESULT_HTML = '''
<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>CipherLock - Results</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" rel="stylesheet">
    <link href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css" rel="stylesheet">
    <link href="https://fonts.googleapis.com/css2?family=Orbitron:wght@400;700;900&family=Inter:wght@300;400;500;600&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="{{ url_for('static', filename='result.css') }}">
    
  </head>
  <body>
    <div class="container">
      <div class="row justify-content-center">
        <div class="col-lg-10 col-xl-8">
          <div class="result-card p-5">
            <h2 class="result-title">
              <i class="fas fa-check-circle me-3"></i>
              Operation Complete
            </h2>
            
            <div class="stats-grid">
              <div class="stat-card">
                <div class="stat-value">{{cipher|title}}</div>
                <div class="stat-label">Cipher Algorithm</div>
              </div>
              <div class="stat-card">
                <div class="stat-value">{{operation|title}}</div>
                <div class="stat-label">Operation</div>
              </div>
              <div class="stat-card">
                <div class="stat-value" id="charCount">0</div>
                <div class="stat-label">Characters</div>
              </div>
            </div>

            <div class="mb-4">
              <label class="form-label fw-bold mb-3">
                <i class="fas fa-file-alt me-2"></i>
                Result Output
              </label>
              <textarea id="resultText" class="form-control result-textarea" rows="10" readonly>{{result}}</textarea>
            </div>

            <div class="d-flex flex-column flex-sm-row justify-content-between gap-3">
              <a href="/" class="btn-back">
                <i class="fas fa-arrow-left"></i>
                Back to Cipher
              </a>
              <button class="btn-copy" onclick="copyResult()" id="copyBtn">
                <i class="fas fa-copy me-2"></i>
                Copy to Clipboard
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>

    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.bundle.min.js"></script>
    <script src="{{ url_for('static', filename='result_script.js') }}"></script>
    
  </body>
</html>
'''

@app.route('/')
def index():
    return render_template_string(INDEX_HTML)

@app.route('/process', methods=['POST'])
def process():
    mode = request.form.get('mode')
    operation = request.form.get('operation')
    cipher = request.form.get('cipher')
    key = request.form.get('key') or ''
    group5_flag = request.form.get('group5')

    # file handling
    f = request.files.get('file')
    text_in = request.form.get('text','')

    try:
        if mode == 'file':
            if not f:
                flash('No file uploaded for file mode')
                return redirect(url_for('index'))
            data = f.read()
            key_bytes = key.encode('utf-8')
            if not key_bytes:
                raise ValueError('Key for file mode must be non-empty')
            if operation=='encrypt':
                out_bytes = file_encrypt_bytes(data, key_bytes)
            else:
                out_bytes = file_decrypt_bytes(data, key_bytes)
            # Return file as download
            flash('file_success')
            return send_file(io.BytesIO(out_bytes), as_attachment=True,
                             download_name=(('enc_' if operation=='encrypt' else 'dec_')+f.filename))
        else:
            # text mode
            s = text_in or ''
            result = ''
            if cipher == 'shift':
                a = int(key.strip()) if key.strip()!='' else 0
                if operation=='encrypt':
                    result = shift_encrypt(s, a)
                else:
                    result = shift_decrypt(s, a)
            elif cipher == 'substitution':
                if operation=='encrypt':
                    result = substitution_encrypt(s, key)
                else:
                    result = substitution_decrypt(s, key)
            elif cipher == 'affine':
                parts = [int(x.strip()) for x in key.split(',') if x.strip()!='']
                if len(parts)!=2:
                    raise ValueError('Affine key must be two integers a,b')
                a,b = parts
                if operation=='encrypt':
                    result = affine_encrypt(s, a, b)
                else:
                    result = affine_decrypt(s, a, b)
            elif cipher == 'vigenere':
                if operation=='encrypt':
                    result = vigenere_encrypt(s, key)
                else:
                    result = vigenere_decrypt(s, key)
            elif cipher == 'hill':
                if operation=='encrypt':
                    result = hill_encrypt(s, key)
                else:
                    result = hill_decrypt(s, key)
            elif cipher == 'permutation':
                if operation=='encrypt':
                    result = permutation_encrypt(s, key)
                else:
                    result = permutation_decrypt(s, key)
            else:
                raise ValueError('Unknown cipher')

            # Group 5 letters jika dipilih
            if group5_flag:
                result_disp = group5(result)
            else:
                result_disp = result

            # Render halaman hasil
            return render_template_string(
                RESULT_HTML,
                cipher=cipher,
                operation=operation,
                result=result_disp
            )

    except Exception as e:
        flash(str(e))
        return redirect(url_for('index'))

if __name__ == '__main__':
    app.run(debug=True)
