import base64
import io
from flask import Flask, render_template, request
from werkzeug.utils import secure_filename

import numpy as np
import cv2

from stego import (
    encrypt_message,
    decrypt_message,
    prepare_payload_for_embedding,
    parse_embedded_payload,
    embed_payload_in_image,
    extract_payload_from_image,
)

app = Flask(__name__)


def image_bytes_to_base64(img: np.ndarray, fmt='.png') -> str:
    success, buf = cv2.imencode(fmt, img)
    if not success:
        raise RuntimeError('Could not encode image')
    b64 = base64.b64encode(buf.tobytes()).decode('ascii')
    return f'data:image/png;base64,{b64}'


@app.route('/', methods=['GET'])
def index():
    return render_template('index.html')


@app.route('/encrypt', methods=['GET'])
def encrypt_page():
    return render_template('encrypt.html')


@app.route('/hide', methods=['POST'])
def hide():
    file = request.files.get('file')
    passphrase = request.form.get('passphrase', '')
    message = request.form.get('message', '').encode('utf-8')

    if not file or not passphrase or not message:
        return render_template('index.html', error='Please provide file, passphrase and message')

    data = file.read()

    try:
        encrypted = encrypt_message(passphrase, message)
        embed_payload = prepare_payload_for_embedding(encrypted)

        arr = np.frombuffer(data, dtype=np.uint8)
        img = cv2.imdecode(arr, cv2.IMREAD_UNCHANGED)
        if img is None:
            return render_template('encrypt.html', error='Could not read image')

        stego = embed_payload_in_image(img, embed_payload)
        orig_b64 = image_bytes_to_base64(img)
        stego_b64 = image_bytes_to_base64(stego)
        return render_template('encrypt.html', original_image=orig_b64, stego_image=stego_b64, success='Hidden into image')

    except Exception as e:
        return render_template('encrypt.html', error=str(e))


# /extract removed; use /decrypt page instead


@app.route('/decrypt', methods=['GET', 'POST'])
def decrypt_page():
    if request.method == 'GET':
        return render_template('decrypt.html')
    file = request.files.get('file')
    passphrase = request.form.get('passphrase', '')
    if not file or not passphrase:
        return render_template('decrypt.html', error='Provide file and passphrase')
    data = file.read()
    try:
        arr = np.frombuffer(data, dtype=np.uint8)
        img = cv2.imdecode(arr, cv2.IMREAD_UNCHANGED)
        if img is None:
            return render_template('decrypt.html', error='Could not read image')
        lbytes = extract_payload_from_image(img, 4)
        length = int.from_bytes(lbytes, 'big')
        raw = extract_payload_from_image(img, 4 + length)
        _, payload = parse_embedded_payload(raw)
        plaintext = decrypt_message(passphrase, payload).decode('utf-8')
        return render_template('decrypt.html', extracted=plaintext, success='Decryption OK')
    except Exception as e:
        return render_template('decrypt.html', error=str(e))


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
