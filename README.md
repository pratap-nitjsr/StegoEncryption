# Steganography + Encryption

This project shows how to encrypt a short message and hide it inside an image using simple LSB steganography and authenticated symmetric encryption.

Features
- Fernet (authenticated) encryption; keys derived from a passphrase using PBKDF2-HMAC-SHA256
- LSB embedding into image bytes (one LSB per byte)
- Flask web UI with separate pages for encrypt/hide and decrypt/extract

Quick start (PowerShell)

1. Create a virtual environment and install dependencies:

```powershell
python -m venv .venv; .\.venv\Scripts\activate; pip install -r requirements.txt
```

2. Run the app

```powershell
python app.py
```

3. Open the app in your browser:

- Landing page: http://127.0.0.1:5000
- Encrypt & Hide page: http://127.0.0.1:5000/encrypt
- Decrypt page: http://127.0.0.1:5000/decrypt

Notes and limitations
- Embedding is a single LSB per image byte. This is simple and may be detectable by steganalysis.
- Capacity: The image must have at least 8 * (4 + encrypted_payload_size) bytes available; PNG is recommended (no lossy recompression).
- Cryptography: Fernet provides confidentiality and integrity. The encrypted payload stored in the image includes a random salt so the same passphrase works on extraction.

Security
- Use a strong passphrase. PBKDF2 is used to slow down brute-force attacks.

Files of interest
- `stego.py` - core library (encryption + image LSB embed/extract)
- `app.py` - Flask app and routes
- `templates/encrypt.html` - encrypt/hide page
- `templates/decrypt.html` - decrypt/extract page
- `templates/index.html` - landing page
- `static/css/style.css` - UI styling
- `requirements.txt` - Python dependencies
