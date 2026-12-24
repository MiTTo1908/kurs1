# BizSchoolPro — Защищённая ИС «Бизнес-школа» (Executive MBA)

Курсовая работа по дисциплине **«Технологии и методы программирования» (ТиМП, 2026)**.  
Автор: **Старосельцев Михаил Евгеньевич**, группа **ИБ-52б** (ЮЗГУ, кафедра информационной безопасности).  
Руководитель: **А. Л. Марухленко**.

---

## О проекте

**BizSchoolPro** — защищённая информационная система и REST API для управления программами **Executive MBA**. Платформа обеспечивает хранение персональных данных слушателей и защиту коммерческой интеллектуальной собственности (авторских лекций и бизнес-кейсов).

**Профильные акценты информационной безопасности:**
- **DRM-защита коммерческих материалов от скачивания:** блокировка `/lectures/<id>/download` (`403`), потоковая выдача с `X-Content-Protection` и `Cache-Control: no-store`, динамическая сетка водяных знаков, CSS-блокировка выделения и печати (`@media print`), JS-перехват `copy`/`contextmenu`/`Ctrl+S`/`Ctrl+P` с логированием инцидентов.
- **RFC 7519 HS256 JWT-авторизация:** выпуск подписанных токенов с уникальным `jti`, жёсткая проверка алгоритма (`alg: none` → `401`), контроль `exp` и мгновенный отзыв токена в таблице `user_sessions`.
- **Неизменяемый журнал аудита `AuditLog`:** цепочка хешей SHA-256 (`prev_hash → curr_hash`).

---

## Технологический стек

| Слой | Технологии |
|---|---|
| Backend | Python 3, Flask 3.1, Flask-SQLAlchemy, Flask-Login, Flask-WTF |
| СУБД | PostgreSQL (`psycopg2-binary`), 9 таблиц + VIEW `v_course_analytics_2026` |
| Криптография и ИБ | `PBKDF2-HMAC-SHA256` (600 000 итераций), `Fernet` (AES-128-CBC + HMAC-SHA256), `HMAC-SHA256`, RFC 7519 `HS256 JWT`, `SHA-256` цепочка аудита, `Bleach` |
| Frontend | Bootstrap 5, тема Executive Navy (`#0F2544`) + Gold (`#C59B27`), Jinja2 |

---

## Структура проекта

```text
Course_work/
├── .env.example              # Шаблон переменных окружения (без реальных секретов)
├── .gitignore                # Исключения Git
├── requirements.txt          # Зависимости Python
├── config.py                 # Конфигурация приложения, cookie, JWT и таймауты сессий
├── encryption.py             # Fernet, HMAC-SHA256, RFC 7519 HS256 JWT
├── models.py                 # 9 ORM-моделей PostgreSQL, RBAC, user_sessions, AuditLog
├── forms.py                  # WTForms со строгой валидацией и CSRF
├── app.py                    # Веб-маршруты, JWT REST API, DRM-заголовки, антибрутфорс
├── seed_db.py                # Генератор 5 250+ записей за 2026 год
├── postman_collection.json   # Коллекция Postman v2.1.0 (13 сценариев проверки ИБ)
├── static/css/style.css      # Тема Executive Navy + Gold и DRM-стили водяного знака
├── templates/                # Jinja2-шаблоны с автоэкранированием
└── docs/
    ├── Proekt.md             # Этап 1: архитектура, 9 таблиц + VIEW, RBAC, DRM и JWT
    ├── Etap2.md              # Этап 2: CRUD, API, валидация, 5 250+ записей 2026
    └── Etap3_Zashita.md      # Этап 3: механизмы ИБ (JWT, DRM, Fernet, AuditLog)
```

---

## Быстрый старт и переменные окружения

```bash
# 1. Виртуальное окружение и зависимости
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# 2. Создать .env на основе .env.example и задать собственные ключи
cp .env.example .env

# 3. Заполнить PostgreSQL данными за 2026 год (5 250+ записей)
python3 seed_db.py

# 4. Запустить сервер
python3 app.py
```

### Обязательные переменные в `.env` (пример без реальных секретов)

```env
SECRET_KEY=<случайная-строка-flask>
JWT_SECRET_KEY=<случайная-строка-hs256>
DATABASE_URL=postgresql://<user>:<password>@127.0.0.1:5432/bizschoolpro_db
ENCRYPTION_KEY=<ключ-fernet-base64>
HMAC_SECRET_KEY=<ключ-hmac-sha256>
```

Сервер запускается по адресу `http://127.0.0.1:5000`.

---

## Демонстрационные учётные записи

| Роль | Логин | Email | Пароль | Описание прав |
|---|---|---|---|---|
| `owner` | `owner_bs` | `owner@bizschool.ru` | `Owner#2026!` | Полный доступ, смена ролей, аудит, управление всеми сессиями |
| `admin` | `admin_bs` | `admin@bizschool.ru` | `Admin#2026!` | Админ-панель, аналитика 2026, управление `client`/`worker`, `AuditLog` |
| `worker` | `lecturer_volkov` | `lecturer1@bizschool.ru` | `Lecturer#2026!` | Ведение собственных курсов, лекций и проверка бизнес-кейсов |
| `client` | `student_petrov` | `student1@bizschool.ru` | `Student#2026!` | Личный кабинет, доступ строго к оплаченным программам и лекциям |

---

## Обзор веб-маршрутов и JWT REST API

### Основные веб-маршруты
- `GET /` — главная страница ИС «BizSchoolPro».
- `GET /courses` — каталог программ Executive MBA.
- `GET /lectures/<id>` — защищённый просмотрщик лекций (водяной знак, блокировка копирования и печати).
- `GET /lectures/<id>/download` — заблокированное скачивание коммерческого материала (`HTTP 403`).
- `GET /login`, `POST /login`, `GET /register`, `POST /logout` — аутентификация и сессии.
- `GET /cabinet` — личный кабинет слушателя.
- `GET /admin` — панель администратора, аналитика `v_course_analytics_2026`, `AuditLog`.

### JWT REST API
| Метод и путь | Авторизация | Назначение |
|---|---|---|
| `POST /api/auth/token` | Нет | Выпуск RFC 7519 `HS256` JWT с уникальным `jti` |
| `GET /api/auth/me` | `Bearer JWT` | Проверка действующего токена и возврат профиля |
| `POST /api/auth/revoke` | `Bearer JWT` | Немедленный отзыв токена по `jti` в `user_sessions` |
| `GET /api/courses` | Нет | Публичный каталог программ Executive MBA |
| `GET /api/lectures/<id>/stream` | `Bearer JWT` / сессия | Потоковая выдача лекции с DRM-заголовками и `watermark_token` |
| `GET /api/cases/<id>` | `Bearer JWT` / сессия | Доступ к бизнес-кейсу с проверкой Anti-IDOR |
| `GET /api/student/cabinet` | `Bearer JWT` / сессия | Профиль, зачисления и прогресс слушателя |
| `POST /api/security/content-violation` | Сессия / `Bearer JWT` | Регистрация попыток копирования, печати, контекстного меню |

---

## Протокол ручного пентестинга

Все проверки выполняются **исключительно вручную**: браузер, DevTools (`F12`), `curl`, Postman ([`postman_collection.json`](postman_collection.json)) и `psql`.

### 1. Проверка Security Headers
```bash
curl -sI http://127.0.0.1:5000/ | grep -Ei 'content-security-policy|x-content-type-options|x-frame-options|referrer-policy'
```
Ожидаемо: наличие `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy`.

### 2. Отклонение формы без CSRF (`400`)
```bash
curl -i -s -X POST http://127.0.0.1:5000/login \
  -d "login_id=student1@bizschool.ru&password=Student#2026!" | head -n 10
```
Ожидаемо: `HTTP/1.1 400 BAD REQUEST` и упоминание отсутствующего CSRF-токена.

### 3. Проверка SQL-инъекции (вход по API и форме)
```bash
curl -i -s -X POST http://127.0.0.1:5000/api/auth/token \
  -H "Content-Type: application/json" \
  -d '{"login_id":"'\'' OR '\''1'\''='\''1'\''; --","password":"wrong"}' | head -n 10
```
Ожидаемо: отказ (`401 Unauthorized`), обход аутентификации невозможен.

### 4. Проверка XSS (`<script>alert(1)</script>`)
В форме ввода комментария / описания / регистрации в браузере (DevTools → Console/Elements) отправить `<script>alert(1)</script>`.  
Ожидаемо: тег удалён библиотекой `bleach` или экранирован Jinja2, всплывающее окно не выполняется.

### 5. Проверка DRM и Anti-IDOR (`403`)
```bash
# Получение токена слушателя
TOKEN=$(curl -s -X POST http://127.0.0.1:5000/api/auth/token \
  -H "Content-Type: application/json" \
  -d '{"login_id":"student1@bizschool.ru","password":"Student#2026!"}' \
  | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('token') or d.get('access_token',''))")

# Поток открытой лекции (ожидаемо 200, X-Content-Protection, Cache-Control: no-store, watermark_token)
curl -i -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:5000/api/lectures/1/stream | head -n 20

# Anti-IDOR: обращение к лекции закрытого курса #3 (ожидаемо 403)
curl -o /dev/null -s -w "%{http_code}\n" -H "Authorization: Bearer $TOKEN" http://127.0.0.1:5000/api/lectures/9/stream

# Блокировка прямого скачивания (ожидаемо 403)
curl -o /dev/null -s -w "%{http_code}\n" -H "Authorization: Bearer $TOKEN" http://127.0.0.1:5000/lectures/1/download
```

### 6. Подмена JWT на `alg: none` (`401`)
```bash
FAKE_JWT="eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxIiwicm9sZSI6Im93bmVyIiwianRpIjoiZm9yZ2VkLW5vbmUtMDEiLCJleHAiOjE4OTM0NTYwMDB9."
curl -o /dev/null -s -w "%{http_code}\n" -H "Authorization: Bearer $FAKE_JWT" http://127.0.0.1:5000/api/lectures/1/stream
```
Ожидаемо: `401`.

### 7. Отзыв JWT по `jti` (`401`)
```bash
# Отзыв токена (ожидаемо 200)
curl -o /dev/null -s -w "%{http_code}\n" -X POST -H "Authorization: Bearer $TOKEN" http://127.0.0.1:5000/api/auth/revoke

# Повторное обращение с отозванным токеном (ожидаемо 401)
curl -o /dev/null -s -w "%{http_code}\n" -H "Authorization: Bearer $TOKEN" http://127.0.0.1:5000/api/auth/me
```

### 8. Проверка защиты от брутфорса (5 неверных попыток → `429`)
```bash
for i in 1 2 3 4 5; do
  echo -n "Attempt $i: "
  curl -o /dev/null -s -w "%{http_code}\n" -X POST http://127.0.0.1:5000/api/auth/token \
    -H "Content-Type: application/json" \
    -d '{"login_id":"student1@bizschool.ru","password":"WrongPassword!"}'
done
```
Ожидаемо: на 5-й попытке возвращается `429`.

### 9. Проверка `AuditLog` SHA-256, `Fernet` и `PBKDF2` в `psql`
```sql
-- Проверка хешей паролей PBKDF2-HMAC-SHA256 и зашифрованных полей Fernet
SELECT username, LEFT(password_hash, 25) AS pwd_alg, LEFT(phone_enc, 16) AS phone_cipher
FROM users LIMIT 5;

-- Проверка шифрования коммерческих лекций
SELECT id, title, LEFT(content_enc, 20) AS content_cipher, drm_enabled
FROM lectures LIMIT 5;

-- Проверка цепочки хешей AuditLog (SHA-256)
SELECT id, event_type, severity, LEFT(prev_hash, 12) AS prev_h, LEFT(curr_hash, 12) AS curr_h
FROM audit_logs ORDER BY id DESC LIMIT 10;

-- Проверка аналитического представления 2026 года
SELECT * FROM v_course_analytics_2026;
```

### 10. Импорт коллекции Postman
Импортировать [`postman_collection.json`](postman_collection.json) в Postman и запустить все 13 сценариев подряд через Collection Runner (при необходимости обновить переменную `closed_lecture_id` на идентификатор лекции закрытого курса #3).

---

## Поэтапная история разработки (Git, 2026)

1. **Этап 1 — Проектирование (`docs/Proekt.md`):** архитектура «BizSchoolPro», 9 таблиц PostgreSQL + VIEW `v_course_analytics_2026`, матрица RBAC на 5 ролей, спецификация DRM и RFC 7519 HS256 JWT.
2. **Этап 2 — Функционал и данные (`docs/Etap2.md`):** Flask-приложение, ORM-модели, REST API, модуль `encryption.py`, тема Executive Navy + Gold, генератор `seed_db.py` (5 250+ записей за 2026 год).
3. **Этап 3 — Защита информации (`docs/Etap3_Zashita.md`):** JWT с проверкой `alg`/`exp` и отзывом по `jti`, DRM-просмотрщик с водяными знаками и блокировкой `/lectures/<id>/download`, Anti-IDOR, `bleach`, антибрутфорс `429`, цепочка `AuditLog` SHA-256.
4. **Этап 4 — Верификация и документация:** ручной пентестинг через браузер/DevTools/`curl`/`psql`, коллекция Postman v2.1.0 (13 сценариев), актуализация `README.md`.
