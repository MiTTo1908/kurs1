import os
from datetime import timedelta
from dotenv import load_dotenv

load_dotenv()


class Config:
    """Конфигурация защищенной ИС «Бизнес-школа» (BizSchoolPro, 2026)."""

    SECRET_KEY = os.getenv('SECRET_KEY', 'bizschoolpro-dev-secret-key-change-in-env-2026')
    HMAC_SECRET_KEY = os.getenv('HMAC_SECRET_KEY', 'bizschoolpro-hmac-dev-key-change-in-env-2026')
    JWT_SECRET_KEY = os.getenv('JWT_SECRET_KEY') or os.getenv('SECRET_KEY', 'bizschoolpro-jwt-dev-key-2026')

    SQLALCHEMY_DATABASE_URI = os.getenv(
        'DATABASE_URL',
        'postgresql://bizschool_user:bizschool_pass_2026@localhost:5432/bizschool_db',
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Время жизни сессионного токена в PostgreSQL (user_sessions)
    SESSION_TOKEN_LIFETIME_MINUTES = int(os.getenv('SESSION_TOKEN_LIFETIME_MINUTES', '5'))
    OWNER_SESSION_LIFETIME_MINUTES = int(os.getenv('OWNER_SESSION_LIFETIME_MINUTES', '15'))

    # Время жизни JWT-токена (RFC 7519, HS256) для защищенного доступа к материалам
    JWT_LIFETIME_MINUTES = int(os.getenv('JWT_LIFETIME_MINUTES', '5'))
    OWNER_JWT_LIFETIME_MINUTES = int(os.getenv('OWNER_JWT_LIFETIME_MINUTES', '15'))

    # Политика защиты от перебора паролей (брутфорса)
    MAX_FAILED_LOGIN_ATTEMPTS = 5
    LOGIN_LOCKOUT_MINUTES = 5

    # Параметры cookie сессии
    PERMANENT_SESSION_LIFETIME = timedelta(hours=12)
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = 'Lax'
    SESSION_COOKIE_SECURE = os.getenv('SESSION_COOKIE_SECURE', '0') == '1'

    # Защита от CSRF и ограничение размера запроса
    WTF_CSRF_ENABLED = True
    MAX_CONTENT_LENGTH = 2 * 1024 * 1024
