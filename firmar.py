#!/usr/bin/env python3
"""
Herramienta del canal de actualización (dominio A) de TVEOTV Universal.

Uso:
  python firmar.py claves                 -> crea clave_privada.pem y muestra la clave pública
  python firmar.py sha256 <archivo>       -> muestra el SHA-256 de un APK o instalador
  python firmar.py firmar tveotv/config.json -> genera tveotv/update.json firmado (una carpeta por marca)

Requisito: pip install cryptography
La clave privada (clave_privada.pem) NUNCA se sube al repositorio.
"""
import base64
import hashlib
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

CLAVE = Path("clave_privada.pem")


def claves():
    if CLAVE.exists():
        sys.exit("Ya existe clave_privada.pem. No la sobrescribas: las apps instaladas dependen de ella.")
    privada = Ed25519PrivateKey.generate()
    CLAVE.write_bytes(privada.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    publica = privada.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    print("Clave privada guardada en clave_privada.pem (haz copia de seguridad fuera del repo).")
    print("Clave pública (cópiala dentro de la app):")
    print(base64.b64encode(publica).decode())


def sha256(ruta):
    h = hashlib.sha256()
    with open(ruta, "rb") as f:
        for bloque in iter(lambda: f.read(1 << 20), b""):
            h.update(bloque)
    print(h.hexdigest())


def firmar(ruta_config):
    if not CLAVE.exists():
        sys.exit("No encuentro clave_privada.pem. Ejecuta primero: python firmar.py claves")
    privada = serialization.load_pem_private_key(CLAVE.read_bytes(), password=None)
    config = json.loads(Path(ruta_config).read_text(encoding="utf-8"))
    # Texto exacto que se firma; la app verifica la firma sobre estos mismos bytes.
    data = json.dumps(config, ensure_ascii=False, separators=(",", ":"))
    firma = privada.sign(data.encode("utf-8"))
    salida = {"data": data, "sig": base64.b64encode(firma).decode()}
    destino = Path(ruta_config).with_name("update.json")
    destino.write_text(json.dumps(salida, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"{destino} generado (config_version {config.get('config_version')}).")


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "claves":
        claves()
    elif len(sys.argv) == 3 and sys.argv[1] == "sha256":
        sha256(sys.argv[2])
    elif len(sys.argv) == 3 and sys.argv[1] == "firmar":
        firmar(sys.argv[2])
    else:
        print(__doc__)
