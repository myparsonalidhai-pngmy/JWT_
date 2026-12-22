import json
import base64
import asyncio
import httpx
from Crypto.Cipher import AES
from flask import Flask, request, jsonify
import logging
import os
from google.protobuf import json_format

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

try:
    from proto import FreeFire_pb2
    logger.info("Successfully imported FreeFire_pb2")
except ImportError as e:
    logger.error(f"Failed to import FreeFire_pb2: {e}")
    raise ImportError("Ensure FreeFire_pb2.py is in the proto/ directory and correctly generated.")

# === Settings (aligned with gen.py) ===
MAIN_KEY = base64.b64decode('WWcmdGMlREV1aDYlWmNeOA==')
MAIN_IV = base64.b64decode('Nm95WkRyMjJFM3ljaGpNJQ==')

USERAGENT = "Dalvik/2.1.0 (Linux; U; Android 13; CPH2095 Build/RKQ1.211119.001)"
RELEASEVERSION = "OB56"
GEN_APP_VER = "1.135.3"
GEN_UVER = "2018.4.12f1"
GEN_HKEY = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"

# Login servers per region (from gen.py CLIENTBP / login servers)
LOGIN_SERVERS = {
    "IND": ["https://loginbp.freefireind.in", "https://loginbp.ppmainecoonghj.com"],
    "DEFAULT": ["https://loginbp.ppmainecoonghj.com", "https://loginbp.ggblueshark.com"],
}

# OAuth token endpoints used by gen.py
OAUTH_TOKEN_URL = "https://100067.connect.garena.com/api/v2/oauth/guest/token:grant"

app = Flask(__name__)


def pad(text: bytes) -> bytes:
    padding_length = AES.block_size - (len(text) % AES.block_size)
    return text + bytes([padding_length] * padding_length)


def aes_cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    aes = AES.new(key, AES.MODE_CBC, iv)
    return aes.encrypt(pad(plaintext))


async def json_to_proto(json_data: str, proto_message) -> bytes:
    json_format.ParseDict(json.loads(json_data), proto_message)
    return proto_message.SerializeToString()


async def get_access_token(uid: str, password: str, region: str = "DEFAULT"):
    """
    Fixed: use the guest/token:grant JSON endpoint from gen.py instead of the
    broken form-encoded /oauth/guest/token/grant URL.
    """
    payload = {
        "client_id": 100067,
        "client_secret": GEN_HKEY,
        "client_type": 2,
        "password": password,
        "response_type": "token",
        "uid": int(uid),
    }
    headers = {
        "User-Agent": USERAGENT,
        "Accept": "application/json",
        "Accept-Encoding": "gzip",
        "Content-Type": "application/json; charset=utf-8",
        "Host": "100067.connect.garena.com",
    }
    async with httpx.AsyncClient(timeout=15) as client:
        logger.info(f"Requesting access token from {OAUTH_TOKEN_URL} for uid={uid}")
        resp = await client.post(OAUTH_TOKEN_URL, json=payload, headers=headers)
        resp.raise_for_status()
        data = resp.json()
        # gen.py reads open_id/access_token from "data" or top-level
        d = data.get("data") if isinstance(data.get("data"), dict) else data
        access_token = d.get("access_token") or "0"
        open_id = d.get("open_id") or "0"
        if access_token == "0" or open_id == "0":
            logger.warning(f"Invalid token response: {data}")
        return access_token, open_id


async def create_jwt(uid: str, password: str, region: str = "DEFAULT"):
    token_val, open_id = await get_access_token(uid, password, region)

    body = json.dumps({
        "open_id": open_id,
        "open_id_type": "4",
        "login_token": token_val,
        "orign_platform_type": "4",
    })
    proto_bytes = await json_to_proto(body, FreeFire_pb2.LoginReq())
    payload = aes_cbc_encrypt(MAIN_KEY, MAIN_IV, proto_bytes)

    servers = LOGIN_SERVERS.get(region.upper(), LOGIN_SERVERS["DEFAULT"])
    last_err = None
    for base in servers:
        host = base.replace("https://", "").replace("http://", "").split("/")[0]
        url = f"{base}/MajorLogin"  # FIXED: was base "/" — correct path is /MajorLogin
        headers = {
            "User-Agent": USERAGENT,
            "Connection": "Keep-Alive",
            "Accept-Encoding": "gzip",
            "Content-Type": "application/octet-stream",
            "Expect": "100-continue",
            "X-Unity-Version": GEN_UVER,
            "X-GA": "v1 1",
            "ReleaseVersion": RELEASEVERSION,
            "Host": host,
        }
        try:
            async with httpx.AsyncClient(timeout=15) as client:
                logger.info(f"POST {url}")
                resp = await client.post(url, data=payload, headers=headers)
                resp.raise_for_status()
                msg = json.loads(
                    json_format.MessageToJson(FreeFire_pb2.LoginRes.FromString(resp.content))
                )
                token = msg.get("token", "0")
                if token and token != "0":
                    return {
                        "token": f"{token}",
                        "region": msg.get("lockRegion", "0"),
                        "server_url": msg.get("serverUrl", "0"),
                    }
                last_err = f"No token in response: {msg}"
        except Exception as e:
            last_err = f"{base}: {type(e).__name__}: {e}"
            logger.error(last_err)
            continue

    raise RuntimeError(f"JWT creation failed on all login servers: {last_err}")


@app.route('/api/health', methods=['GET'])
def health_check():
    return jsonify({"status": "API is running", "version": RELEASEVERSION}), 200


@app.route('/api/token', methods=['GET'])
def get_jwt():
    try:
        uid = request.args.get('uid')
        password = request.args.get('password')
        region = request.args.get('region', 'DEFAULT')
        if not uid or not password:
            return jsonify({"error": "Please provide both uid and password."}), 400
        result = asyncio.run(create_jwt(uid, password, region))
        return jsonify(result), 200
    except Exception as e:
        logger.error(f"Error in get_jwt: {e}")
        return jsonify({"error": f"Failed to generate JWT: {str(e)}"}), 500


if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port)
