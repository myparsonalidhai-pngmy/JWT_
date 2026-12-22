import json
import base64
import asyncio
import httpx
from Crypto.Cipher import AES
from flask import Flask, request, jsonify
import logging
import os
import time
import random
import uuid
from datetime import datetime, timezone
from google.protobuf import json_format

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

from proto import FreeFire_pb2

# === 常量（对齐 gen.py OB56）===
MAIN_KEY = base64.b64decode('WWcmdGMlREV1aDYlWmNeOA==')
MAIN_IV = base64.b64decode('Nm95WkRyMjJFM3ljaGpNJQ==')
GEN_HKEY = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"
GEN_APP_VER = "1.135.3"
GEN_APP_VER_CODE = "2019121489"
GEN_RELEASE_VER = "OB56"
GEN_UVER = "2018.4.12f1"

# OAuth 端点（gen.py 使用的 JSON 格式）
OAUTH_TOKEN_URL = "https://100067.connect.garena.com/api/v2/oauth/guest/token:grant"

LOGIN_SERVERS = {
    "IND": ["https://loginbp.freefireind.in", "https://loginbp.ppmainecoonghj.com"],
    "DEFAULT": ["https://loginbp.ppmainecoonghj.com", "https://loginbp.ggblueshark.com"],
}

app = Flask(__name__)


def pad(text: bytes) -> bytes:
    pl = AES.block_size - (len(text) % AES.block_size)
    return text + bytes([pl] * pl)


def aes_cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    return AES.new(key, AES.MODE_CBC, iv).encrypt(pad(plaintext))


async def get_access_token(uid: str, password: str):
    payload = {
        "client_id": 100067,
        "client_secret": GEN_HKEY,
        "client_type": 2,
        "password": password,
        "response_type": "token",
        "uid": int(uid),
    }
    headers = {
        "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 13; CPH2095 Build/RKQ1.211119.001)",
        "Accept": "application/json",
        "Content-Type": "application/json; charset=utf-8",
        "Host": "100067.connect.garena.com",
    }
    async with httpx.AsyncClient(timeout=15) as client:
        r = await client.post(OAUTH_TOKEN_URL, json=payload, headers=headers)
        r.raise_for_status()
        data = r.json()
        d = data.get("data") if isinstance(data.get("data"), dict) else data
        return d.get("access_token", "0"), d.get("open_id", "0")


def build_full_login_fields(open_id: str, access_token: str, region: str = "DEFAULT") -> dict:
    """
    构建 OB56 MajorLogin 所需的完整设备字段。
    字段编号严格对齐 gen.py 的 build_ob56_login_fields()。
    """
    seed = str(uuid.uuid4())
    # 确定性 UUID 与 IP（简化版）
    import hashlib
    h = hashlib.sha256(seed.encode()).hexdigest()
    dev_uuid = f"{h[:8]}-{h[8:12]}-4{h[13:16]}-a{h[17:20]}-{h[20:32]}"
    stable_ip = f"103.108.{1 + (int(h[0:2], 16) % 253)}.{2 + (int(h[2:4], 16) % 251)}"

    sync_ts = int(datetime.now(timezone.utc).timestamp())
    sync_str = datetime.fromtimestamp(sync_ts + 21600, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

    is_ind = region.upper() in ("IND", "IN")
    lib_path = (
        "/data/app/~~OlJmIW-Yzl-44x2WnJP4Nw==/com.garena.game.ffi-_eDk_pQQMiFk1YUeqwJBvQ==/lib/arm64"
        if is_ind else
        "/data/app/com.dts.freefireth-luEmAzOfnaLrcevaINXDzw==/lib/arm64"
    )
    apk_path = (
        "dd9d4c174e0472d34b7fd34bd5924bc9|/data/app/~~OlJmIW-Yzl-44x2WnJP4Nw==/com.garena.game.ffi-_eDk_pQQMiFk1YUeqwJBvQ==/base.apk"
        if is_ind else
        "2005116b63d621a3d42d55a46afff998|/data/app/com.dts.freefireth-luEmAzOfnaLrcevaINXDzw==/base.apk"
    )

    # 注意：这里的键名需要与 FreeFire_pb2.LoginReq 的字段名匹配。
    # 如果 protobuf 定义中字段名不同（如 open_id 对应 field 22），
    # 请根据你的 FreeFire_pb2 实际字段名调整。以下按 gen.py 的数字字段语义映射为常见名称。
    fields = {
        # 基础认证（gen.py 的 22, 23, 29）
        "open_id": open_id,
        "open_id_type": "4",
        "access_token": access_token,
        # 版本与设备（gen.py 的 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18）
        "version": GEN_APP_VER,
        "os_info": "Android OS 9 / API-28 (TP1A.220624.014/S908EXXS2BWA2)",
        "device_type": "Handheld",
        "carrier": "AT&T",
        "connection": "WIFI",
        "screen_width": 1280,
        "screen_height": 720,
        "dpi": "240",
        "cpu_info": "ARMv7 VFPv3 NEON | 2000 | 2",
        "total_ram": 2998,
        "gpu": "Adreno (TM) 540",
        "gpu_version": "OpenGL ES 3.2 (4.5.0 NVIDIA 560.94)",
        # 设备标识（gen.py 的 19, 20, 21）
        "google_account": f"Google|{dev_uuid}",
        "ip": stable_ip,
        "language": "en",
        # 设备型号与区域（gen.py 的 25, 26）
        "device_model": "samsung SM-S908E",
        "region": "IND" if is_ind else region.upper(),
        # 同步与标志（gen.py 的 3, 30, 41, 42）
        "sync_str": sync_str,
        "unknown30": 1,
        "carrier2": "AT&T",
        "connection2": "WIFI",
        # 会话与版本号（gen.py 的 57, 60-67, 73, 74, 76-79, 81, 83）
        "session_id": "7428b253defc164018c604a1ebbfebdf",
        "val60": 128886,
        "val61": 113791,
        "val62": 7998,
        "val63": 5785,
        "val64": 120361,
        "val65": 128886,
        "val66": 120361,
        "val67": 128886,
        "val73": 1,
        "lib_path": lib_path,
        "val76": 1,
        "apk_signature": apk_path,
        "val78": 3,
        "val79": 2,
        "arch": "64",
        "version_code": GEN_APP_VER_CODE,
        # 图形与系统（gen.py 的 85-88, 92-97, 99, 100）
        "gfx_renderer": "OpenGLES2",
        "max_texture_size": 4095,
        "cores": 4,
        "val92": 9622,
        "platform": "android",
        "val94": "KqsHT1hO1xhyQE4gOz5eq2jezkBXoumfV0v2eLvK19diMOQRnISUlcWJWKey66B09v/TlkvzDswFhx5cm+ApsbUHZxg=",
        "val95": 61111207,
        "val96": '{"cur_rate":null,"support_etc2":false}',
        "val97": 1,
        "val99": "4",
        "val100": "4",
        # 加密二进制字段（gen.py 的 102, 108）— 必须提供，否则服务器可能校验失败
        # 由于 json_format 无法直接传 bytes，这里用 base64 字符串占位，
        # 实际需要根据 FreeFire_pb2 的字段类型决定是 bytes 还是 string。
        # 如果你使用 ParseDict，bytes 字段需要 base64 编码。
        # 简化：暂时省略或从 gen.py 复制常量。
        # "f102": base64.b64encode(OB56_F102).decode(),
        # "f108": base64.b64encode(OB56_F108).decode(),
        "val104": 66549,
        "val105": 1,
        "val106": "https://dl-bs.ggpolarbear.com/live/ABHotUpdates/|https://core-bs.ggpolarbear.com/live/ABHotUpdates/|6a424c8e961f5b2ca2bb70259b5a2685",
        "val107": "1.d730388340c30660",
    }
    return fields


async def create_jwt(uid: str, password: str, region: str = "DEFAULT"):
    token_val, open_id = await get_access_token(uid, password)
    if token_val == "0" or open_id == "0":
        raise RuntimeError("OAuth token/open_id invalid")

    # 构建完整字段并序列化为 protobuf
    fields = build_full_login_fields(open_id, token_val, region)
    req_msg = FreeFire_pb2.LoginReq()
    # 使用 ParseDict 按字段名填充（需要 LoginReq 的字段名与上述键名匹配）
    # 如果字段名不匹配，请改用数字字段赋值或调整键名。
    json_format.ParseDict(fields, req_msg)
    proto_bytes = req_msg.SerializeToString()
    payload = aes_cbc_encrypt(MAIN_KEY, MAIN_IV, proto_bytes)

    servers = LOGIN_SERVERS.get(region.upper(), LOGIN_SERVERS["DEFAULT"])
    last_err = None
    for base in servers:
        host = base.replace("https://", "").replace("http://", "").split("/")[0]
        url = f"{base}/MajorLogin"
        headers = {
            "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 13; CPH2095 Build/RKQ1.211119.001)",
            "Connection": "Keep-Alive",
            "Accept-Encoding": "gzip",
            "Content-Type": "application/octet-stream",
            "Expect": "100-continue",
            "X-Unity-Version": GEN_UVER,
            "X-GA": "v1 1",
            "ReleaseVersion": GEN_RELEASE_VER,
            "Host": host,
        }
        try:
            async with httpx.AsyncClient(timeout=15) as client:
                resp = await client.post(url, content=payload, headers=headers)
                if resp.status_code == 400:
                    # 尝试读取错误体，通常包含 protobuf 解码错误或字段缺失提示
                    logger.error(f"400 from {url}, body: {resp.text[:200]}")
                resp.raise_for_status()
                res_msg = FreeFire_pb2.LoginRes()
                res_msg.ParseFromString(resp.content)
                token = res_msg.token
                if token:
                    return {
                        "token": token,
                        "region": res_msg.lockRegion or "0",
                        "server_url": res_msg.serverUrl or "0",
                    }
                last_err = "No token in LoginRes"
        except Exception as e:
            last_err = f"{base}: {e}"
            logger.error(last_err)
            continue

    raise RuntimeError(f"JWT creation failed on all login servers: {last_err}")


@app.route('/api/health', methods=['GET'])
def health_check():
    return jsonify({"status": "API is running", "version": GEN_RELEASE_VER}), 200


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
