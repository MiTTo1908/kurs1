import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from cryptography.fernet import Fernet, InvalidToken
from dotenv import load_dotenv

load_dotenv()

ENCRYPTION_KEY = os.getenv('ENCRYPTION_KEY')
if not ENCRYPTION_KEY:
    ENCRYPTION_KEY = Fernet.generate_key().decode('utf-8')
    print(f'[WARN] ENCRYPTION_KEY не задан в .env. Сгенерирован временный ключ: {ENCRYPTION_KEY}')

HMAC_SECRET_KEY = os.getenv('HMAC_SECRET_KEY') or os.getenv('SECRET_KEY') or 'bizschoolpro-hmac-dev-key-2026'
JWT_SECRET_KEY = os.getenv('JWT_SECRET_KEY') or os.getenv('SECRET_KEY') or 'bizschoolpro-jwt-dev-key-2026'

fernet = Fernet(ENCRYPTION_KEY.encode('utf-8'))


def encrypt_data(data: str | None) -> str | None:
    """Симметричное шифрование строки (Fernet: AES-128-CBC + HMAC-SHA256)."""
    if data is None or data == '':
        return None
    return fernet.encrypt(str(data).encode('utf-8')).decode('utf-8')


def decrypt_data(token: str | None) -> str | None:
    """Расшифровка Fernet-токена. При ошибке ключа возвращает заглушку."""
    if token is None or token == '':
        return None
    try:
        return fernet.decrypt(str(token).encode('utf-8')).decode('utf-8')
    except (InvalidToken, ValueError, TypeError):
        return '[ошибка расшифровки]'


def compute_hmac(payload: str) -> str:
    """Вычисление имитовставки HMAC-SHA256 для контроля целостности коммерческих материалов."""
    return hmac.new(
        HMAC_SECRET_KEY.encode('utf-8'),
        payload.encode('utf-8'),
        hashlib.sha256,
    ).hexdigest()


def verify_hmac(payload: str, signature: str | None) -> bool:
    """Константно-временная проверка HMAC-SHA256 подписи."""
    if not signature:
        return False
    expected = compute_hmac(payload)
    return hmac.compare_digest(expected, signature)


def mask_phone(phone: str | None) -> str:
    """Обезличивание номера телефона: +7(999)***-**-04."""
    if not phone:
        return '—'
    digits = re.sub(r'\D', '', phone)
    if len(digits) >= 11:
        code = digits[1:4]
        last = digits[-2:]
        return f'+7({code})***-**-{last}'
    if len(digits) >= 4:
        return f'***-**-{digits[-2:]}'
    return '***'


def generate_watermark_token(student_code: str, lecture_id: int, jti: str = '') -> str:
    """Генерация уникального токена динамического водяного знака WM-<student_code>-<8hex>."""
    raw = f'{student_code}|{lecture_id}|{jti}|{HMAC_SECRET_KEY}'
    digest = hashlib.sha256(raw.encode('utf-8')).hexdigest()[:8].upper()
    safe_code = (student_code or 'BS-2026-0000').strip()
    return f'WM-{safe_code}-{digest}'


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def _b64url_decode(segment: str) -> bytes:
    if not isinstance(segment, str) or not segment:
        raise ValueError('Пустой сегмент JWT')
    if not re.fullmatch(r'[A-Za-z0-9_-]+', segment):
        raise ValueError('Недопустимые символы в сегменте JWT')
    padding = '=' * ((4 - len(segment) % 4) % 4)
    try:
        return base64.urlsafe_b64decode(segment + padding)
    except Exception as exc:
        raise ValueError('Ошибка декодирования Base64URL в JWT') from exc


def create_jwt_token(
    user_id: int,
    username: str,
    role: str,
    jti: str | None = None,
    expires_minutes: int = 5,
    secret_key: str | None = None,
) -> tuple[str, str, int]:
    """Формирование подписанного JWT-токена по RFC 7519 (алгоритм HS256, stdlib)."""
    key = (secret_key or JWT_SECRET_KEY).encode('utf-8')
    now = int(time.time())
    expires_in_sec = max(1, int(expires_minutes) * 60)
    token_jti = jti or secrets.token_hex(16)

    header = {'alg': 'HS256', 'typ': 'JWT'}
    payload = {
        'sub': str(user_id),
        'username': username,
        'role': role,
        'jti': token_jti,
        'iat': now,
        'exp': now + expires_in_sec,
        'iss': 'BizSchoolPro',
    }

    header_b64 = _b64url_encode(json.dumps(header, separators=(',', ':'), sort_keys=True).encode('utf-8'))
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(',', ':'), sort_keys=True).encode('utf-8'))
    signing_input = f'{header_b64}.{payload_b64}'.encode('ascii')
    signature = hmac.new(key, signing_input, hashlib.sha256).digest()
    signature_b64 = _b64url_encode(signature)

    return f'{header_b64}.{payload_b64}.{signature_b64}', token_jti, expires_in_sec


def decode_jwt_token(token: str, secret_key: str | None = None) -> dict:
    """Строгая проверка JWT-токена (RFC 7519, только HS256, защита от alg=none)."""
    if not isinstance(token, str) or not token:
        raise ValueError('Токен отсутствует')

    parts = token.strip().split('.')
    if len(parts) != 3 or any(not p for p in parts):
        raise ValueError('Неверный формат JWT: ожидаются 3 непустые части')

    header_b64, payload_b64, signature_b64 = parts

    try:
        header = json.loads(_b64url_decode(header_b64).decode('utf-8'))
    except Exception as exc:
        raise ValueError('Некорректный заголовок JWT') from exc

    if not isinstance(header, dict):
        raise ValueError('Заголовок JWT должен быть объектом JSON')

    alg = header.get('alg')
    if alg != 'HS256':
        raise ValueError(f'Недопустимый алгоритм подписи JWT: {alg!r} (разрешен только HS256)')

    typ = header.get('typ')
    if typ is not None and typ != 'JWT':
        raise ValueError(f'Недопустимый тип токена JWT: {typ!r}')

    key = (secret_key or JWT_SECRET_KEY).encode('utf-8')
    signing_input = f'{header_b64}.{payload_b64}'.encode('ascii')
    expected_sig = _b64url_encode(hmac.new(key, signing_input, hashlib.sha256).digest())

    if not hmac.compare_digest(expected_sig, signature_b64):
        raise ValueError('Неверная криптографическая подпись JWT')

    try:
        payload = json.loads(_b64url_decode(payload_b64).decode('utf-8'))
    except Exception as exc:
        raise ValueError('Некорректная полезная нагрузка JWT') from exc

    if not isinstance(payload, dict):
        raise ValueError('Полезная нагрузка JWT должна быть объектом JSON')

    for claim in ('sub', 'jti', 'iat', 'exp'):
        if claim not in payload or payload[claim] is None or payload[claim] == '':
            raise ValueError(f'Отсутствует обязательное поле JWT: {claim}')

    iat = payload['iat']
    exp = payload['exp']
    if not isinstance(iat, (int, float)) or not isinstance(exp, (int, float)) or isinstance(iat, bool) or isinstance(exp, bool):
        raise ValueError('Поля iat и exp должны быть числовыми отметками времени')

    now = int(time.time())
    if exp <= now:
        raise ValueError('Срок действия JWT истек')
    if iat > now + 60:
        raise ValueError('Некорректное время выпуска JWT (iat в будущем)')

    return payload
