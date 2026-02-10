from flask import Flask, request, jsonify
from transformers import AutoModelForSequenceClassification, AutoTokenizer
import torch
import psutil
import threading
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
from binascii import unhexlify
import sqlite3
from datetime import datetime
import hashlib
import os
import subprocess 
import json


DB_PATH = "logs.db"

# Función para inicializar la base de datos
def init_db():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    # Tabla para registrar dispositivos y su llave (persistente)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS devices (
            device_id TEXT PRIMARY KEY,
            encryption_key TEXT NOT NULL,
            platforms_json TEXT,
            registered_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
    """)
    # Crear la tabla si no existe
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            mac TEXT NOT NULL,
            device_id TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            platform TEXT NOT NULL,
            message TEXT NOT NULL,
            classification TEXT NOT NULL,
            salt TEXT NOT NULL,
            hash TEXT NOT NULL
        )
    """)
    # Tabla para auditoría de acciones de firewall
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS firewall_actions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            action TEXT NOT NULL,
            device_id TEXT,
            reason TEXT,
            timestamp TEXT NOT NULL,
            success INTEGER NOT NULL,
            error_message TEXT
        )
    """)
    conn.commit()
    conn.close()

# Llamar a la función al iniciar el servidor
init_db()

# Función para registrar un log
def log_to_db(mac, device_id, platform, message, classification):
    # Generar un timestamp
    timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

    # Generar un salt aleatorio
    salt = os.urandom(16).hex()

    # Crear el hash con los datos proporcionados
    hash_input = f"{mac}{device_id}{timestamp}{platform}{message}{classification}{salt}"
    hash_output = hashlib.sha256(hash_input.encode()).hexdigest()

    # Guardar en la base de datos
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO logs (mac, device_id, timestamp, platform, message, classification, salt, hash)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (mac, device_id, timestamp, platform, message, classification, salt, hash_output))
    conn.commit()
    conn.close()


def upsert_device(device_id: str, encryption_key: str | None, platforms: list[str] | None) -> None:
    now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute("SELECT encryption_key, platforms_json FROM devices WHERE device_id = ?", (device_id,))
    row = cursor.fetchone()

    if row is None:
        if encryption_key is None:
            raise ValueError("encryption_key is required for first-time registration")

        platforms_json = json.dumps(platforms, ensure_ascii=False) if platforms is not None else None
        cursor.execute(
            """
            INSERT INTO devices (device_id, encryption_key, platforms_json, registered_at, updated_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (device_id, encryption_key, platforms_json, now, now),
        )
    else:
        existing_encryption_key, existing_platforms_json = row[0], row[1]
        merged_key = encryption_key if encryption_key is not None else existing_encryption_key
        merged_platforms_json = (
            json.dumps(platforms, ensure_ascii=False) if platforms is not None else existing_platforms_json
        )
        cursor.execute(
            """
            UPDATE devices
            SET encryption_key = ?, platforms_json = ?, updated_at = ?
            WHERE device_id = ?
            """,
            (merged_key, merged_platforms_json, now, device_id),
        )

    conn.commit()
    conn.close()


def get_device_encryption_key(device_id: str) -> str | None:
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT encryption_key FROM devices WHERE device_id = ?", (device_id,))
    row = cursor.fetchone()
    conn.close()
    return row[0] if row else None


def log_firewall_action(action: str, device_id: str | None, reason: str | None, success: bool, error_message: str | None) -> None:
    """Registra acciones de firewall en la base de datos para auditoría"""
    timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute(
        """
        INSERT INTO firewall_actions (action, device_id, reason, timestamp, success, error_message)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (action, device_id, reason, timestamp, 1 if success else 0, error_message)
    )
    conn.commit()
    conn.close()

app = Flask(__name__)


@app.after_request
def add_cors_headers(response):
    response.headers["Access-Control-Allow-Origin"] = "*"
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"
    return response


# Ruta al directorio que contiene los archivos del modelo
model_path = "./modelo_local"

# Cargar de forma perezosa para no fallar al arranque si faltan archivos del tokenizer
model = None
tokenizer = None


def _has_local_tokenizer_files(path: str) -> bool:
    return any(
        os.path.isfile(os.path.join(path, filename))
        for filename in ("vocab.txt", "tokenizer.json", "vocab.json", "merges.txt")
    )


def ensure_model_loaded() -> None:
    global model, tokenizer

    if model is not None and tokenizer is not None:
        return

    if model is None:
        model = AutoModelForSequenceClassification.from_pretrained(model_path)

    if tokenizer is None:
        if _has_local_tokenizer_files(model_path):
            tokenizer = AutoTokenizer.from_pretrained(model_path)
            return

        tokenizer_model = os.environ.get(
            "TOKENIZER_MODEL",
            "dccuchile/bert-base-spanish-wwm-cased",
        )

        tokenizer = AutoTokenizer.from_pretrained(tokenizer_model)
        os.makedirs(model_path, exist_ok=True)
        tokenizer.save_pretrained(model_path)
        print(f"Tokenizer bootstrap OK: '{tokenizer_model}' guardado en '{model_path}'.")

# Definir las etiquetas personalizadas
labels = ["No Offensive", "Humor and Offensive Comments", "Sexism", "Violence"]

device_keys = {}
device_keys_lock = threading.Lock()

@app.route('/block-internet', methods=['POST'])
def block_internet():
    device_id = None
    reason = None
    try:
        # Obtener datos del request
        data = request.json or {}
        device_id = data.get("deviceId")
        reason = data.get("reason", "Contenido violento detectado")
        target_url = data.get("url", "https://aulasvirtuales.epn.edu.ec")
        
        # Ruta al script de PowerShell
        script_path = os.path.join(os.path.dirname(__file__), "scripts", "blockInternet.ps1")
        
        # Ejecutar el script de PowerShell con permisos de administrador
        # -NoExit mantiene la ventana abierta para ver los resultados
        result = subprocess.run([
            "powershell",
            "-ExecutionPolicy", "Bypass",
            "-NoProfile",
            "-Command",
            f"Start-Process powershell -ArgumentList '-NoExit -ExecutionPolicy Bypass -NoProfile -File \"{script_path}\" -url \"{target_url}\"' -Verb RunAs"
        ], capture_output=True, text=True, timeout=5)
        
        # Registrar acción en base de datos
        log_firewall_action("BLOCK", device_id, reason, True, None)
        
        print(f"Internet bloqueado exitosamente. Razón: {reason}, URL: {target_url}")
        return jsonify({"status": "Internet blocked", "reason": reason, "url": target_url}), 200
    except subprocess.TimeoutExpired:
        error_msg = "Timeout al ejecutar el script de bloqueo"
        log_firewall_action("BLOCK", device_id, reason, False, error_msg)
        print(f"Error blocking internet: {error_msg}")
        return jsonify({"error": error_msg}), 500
    except Exception as e:
        error_msg = str(e)
        log_firewall_action("BLOCK", device_id, reason, False, error_msg)
        print(f"Error blocking internet: {e}")
        return jsonify({"error": "Failed to block internet"}), 500

@app.route('/unblock-internet', methods=['POST'])
def unblock_internet():
    device_id = None
    reason = None
    try:
        # Obtener datos del request
        data = request.json or {}
        device_id = data.get("deviceId")
        reason = data.get("reason", "Desbloqueo manual")
        target_url = data.get("url", "https://aulasvirtuales.epn.edu.ec")
        
        # Ruta al script de PowerShell
        script_path = os.path.join(os.path.dirname(__file__), "scripts", "unblockInternet.ps1")
        
        # Ejecutar el script de PowerShell con permisos de administrador
        # -NoExit mantiene la ventana abierta para ver los resultados
        result = subprocess.run([
            "powershell",
            "-ExecutionPolicy", "Bypass",
            "-NoProfile",
            "-Command",
            f"Start-Process powershell -ArgumentList '-NoExit -ExecutionPolicy Bypass -NoProfile -File \"{script_path}\" -url \"{target_url}\"' -Verb RunAs"
        ], capture_output=True, text=True, timeout=5)
        
        # Registrar acción en base de datos
        log_firewall_action("UNBLOCK", device_id, reason, True, None)
        
        print(f"Internet desbloqueado exitosamente. Razón: {reason}, URL: {target_url}")
        return jsonify({"status": "Internet restored", "reason": reason, "url": target_url}), 200
    except subprocess.TimeoutExpired:
        error_msg = "Timeout al ejecutar el script de desbloqueo"
        log_firewall_action("UNBLOCK", device_id, reason, False, error_msg)
        print(f"Error unblocking internet: {error_msg}")
        return jsonify({"error": error_msg}), 500
    except Exception as e:
        error_msg = str(e)
        log_firewall_action("UNBLOCK", device_id, reason, False, error_msg)
        print(f"Error unblocking internet: {e}")
        return jsonify({"error": "Failed to unblock internet"}), 500

sexism_count = 0  # Contador global para mensajes clasificados como "Sexism"

@app.route('/reset-counter', methods=['POST'])
def reset_counter():
    global sexism_count
    sexism_count = 0  # Reinicia el contador
    print("Counter reset to 0.")
    return jsonify({"status": "Counter reset to 0"}), 200


@app.route('/register-device', methods=['POST'])
def register_device():
    try:
        data = request.json
        deviceId = data.get("deviceId", "")
        platforms = data.get("platforms", [])
        encryptionKey = data.get("encryptionKey", None)

        if not deviceId:
            return jsonify({"error": "No deviceId was provided."}), 400

        # Permite:
        # - registro inicial: deviceId + encryptionKey
        # - actualización: deviceId + platforms
        if encryptionKey is None:
            existing_key = get_device_encryption_key(deviceId)
            if existing_key is None:
                return jsonify({"error": "Device is not registered yet (missing encryptionKey)."}), 400
        else:
            with device_keys_lock:
                device_keys[deviceId] = encryptionKey

        platforms_list = platforms if isinstance(platforms, list) else None
        upsert_device(deviceId, encryptionKey, platforms_list)

        # Aquí puedes procesar el deviceId y las plataformas como desees
        """
        print(f"Device ID recibido: {deviceId}")
        print(f"Llave de encriptación recibida: {encryptionKey}")
        print(f"Plataformas: {platforms}")
        """
        



        

        return jsonify({"status": "Device information received"}), 200
    except Exception as e:
        print(f"Error in register_device: {e}")
        return jsonify({"error": "Intern Server Error"}), 500


# Modificar el endpoint classify para registrar los logs
@app.route('/classify', methods=['POST'])
def classify_text():
    try:
        ensure_model_loaded()
        # Obtener el texto del JSON recibido
        data = request.json
        encrypted_text_hex = data.get("text", "")
        platform = data.get("platform", "")
        deviceId = data.get("deviceId", "")
        ivHex = data.get("iv", "")

        if not encrypted_text_hex or not deviceId or not ivHex:
            return jsonify({"error": "Missing data in the application"}), 400

        # Obtener la clave de cifrado correspondiente al deviceId
        with device_keys_lock:
            encryptionKeyHex = device_keys.get(deviceId)

        if not encryptionKeyHex:
            encryptionKeyHex = get_device_encryption_key(deviceId)
            if encryptionKeyHex:
                with device_keys_lock:
                    device_keys[deviceId] = encryptionKeyHex

        if not encryptionKeyHex:
            return jsonify({"error": "Device ID don't registred"}), 400

        encryptionKey = bytes.fromhex(encryptionKeyHex)
        iv = bytes.fromhex(ivHex)

        # --- Nuevo log: ver el texto cifrado y el IV en el server ---
        """
        print(f"Texto cifrado (hex) recibido: {encrypted_text_hex}")
        print(f"IV (hex) recibido: {ivHex}")
        """

        # Descifrar el texto
        encrypted_text_bytes = unhexlify(encrypted_text_hex)
        cipher = AES.new(encryptionKey, AES.MODE_CBC, iv)
        decrypted_bytes = unpad(cipher.decrypt(encrypted_text_bytes), AES.block_size)
        text = decrypted_bytes.decode('utf-8')

        print(f"Device decrypted text {deviceId}: {text}")
        print(f"Sorting text from the platform: {platform}, Device ID: {deviceId}")

        if not text:
            return jsonify({"error": "No text provided for classification"}), 400

        # Tokenizar el texto y obtener los logits
        inputs = tokenizer(text, return_tensors="pt")
        with torch.no_grad():
            outputs = model(**inputs)
            logits = outputs.logits

        # Convertir logits a probabilidades con softmax
        probs = torch.nn.functional.softmax(logits, dim=-1).cpu().numpy().tolist()[0]
        max_index = probs.index(max(probs))

        # Formatear la respuesta
        classification = labels[max_index]
        response = {
            "level": classification,
            "probability": probs[max_index]
        }

        # Obtener la MAC del servidor
        mac_addresses = []
        for interface, addrs in psutil.net_if_addrs().items():
            for addr in addrs:
                if addr.family == psutil.AF_LINK:  # Tipo de dirección MAC
                    mac_addresses.append(addr.address)
        mac = mac_addresses[0] if mac_addresses else "00:00:00:00:00:00"

        # Registrar en la base de datos
        log_to_db(mac, deviceId, platform, text, classification)

        return jsonify(response)
    except Exception as e:
        print(f"Error when classifying the text: {e}")
        return jsonify({"error": "Intern Server Error"}), 500


@app.route('/get-mac', methods=['GET'])
def get_mac_address():
    try:
        mac_addresses = []
        for interface, addrs in psutil.net_if_addrs().items():
            for addr in addrs:
                if addr.family == psutil.AF_LINK:  # Tipo de dirección MAC
                    mac_addresses.append(addr.address)

        if mac_addresses:
            mac = mac_addresses[0]  # Seleccionar la primera MAC válida
            print(f"MAC address requested: {mac}")
            return jsonify({"mac": mac, "macs": mac_addresses}), 200
        else:
            print("No valid MAC addresses were found.")  # <-- Mensaje de error en la consola del servidor
            return jsonify({"error": "No MAC addresses found"}), 404
    except Exception as e:
        print(f"Error obtaining the MAC: {e}")  # <-- Mensaje de error en la consola del servidor
        return jsonify({"error": "Internal server error"}), 500



if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
