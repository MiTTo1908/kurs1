import secrets
from datetime import timedelta
from urllib.parse import urlparse

import bleach
from flask import (
    Flask,
    abort,
    flash,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_login import (
    LoginManager,
    current_user,
    login_required,
    login_user,
    logout_user,
)
from sqlalchemy import func, or_, text
from sqlalchemy.orm import joinedload

from config import Config
from encryption import (
    create_jwt_token,
    decode_jwt_token,
    generate_watermark_token,
)
from extensions import csrf, db
from forms import (
    AdminPasswordResetForm,
    CaseReviewForm,
    CaseSubmissionForm,
    ChangePasswordForm,
    LoginForm,
    ProfileUpdateForm,
    RegisterForm,
)
from models import (
    ROLES,
    AuditLog,
    BusinessCase,
    BusinessCourse,
    CaseSubmission,
    Enrollment,
    Lecture,
    LectureAccessLog,
    User,
    UserSession,
    utc_now,
)

app = Flask(__name__)
app.config.from_object(Config)
app.json.ensure_ascii = False

db.init_app(app)
csrf.init_app(app)

login_manager = LoginManager(app)
login_manager.login_view = 'login'
login_manager.login_message = 'Для доступа к разделу выполните вход в систему.'
login_manager.login_message_category = 'warning'

# Пороги защиты от автоматизированного выкачивания лекций
LECTURE_RATE_LIMIT_PER_MIN = 10
STAFF_ROLES = ('worker', 'admin', 'owner')
ADMIN_ROLES = ('admin', 'owner')


@login_manager.user_loader
def load_user(user_id):
    try:
        return db.session.get(User, int(user_id))
    except (TypeError, ValueError):
        return None


def client_ip() -> str:
    return (request.headers.get('X-Forwarded-For', request.remote_addr) or '127.0.0.1').split(',')[0].strip()[:64]


def sanitize_text(value: str | None, field_label: str = 'поле') -> str:
    """Очистка пользовательского ввода от XSS через bleach + аудит при удалении тегов."""
    raw = (value or '').strip()
    cleaned = bleach.clean(raw, tags=[], strip=True)
    if raw != cleaned and any(ch in raw for ch in ('<', '>')):
        AuditLog.log_event(
            action='XSS_SANITIZED',
            details=f'Удалены потенциально опасные HTML/JS-теги в поле «{field_label}».',
            status='WARNING',
            user=current_user if current_user.is_authenticated else None,
            ip_address=client_ip(),
        )
    return cleaned


def is_safe_next_url(target: str | None) -> bool:
    if not target:
        return False
    parsed = urlparse(target)
    return not parsed.scheme and not parsed.netloc and target.startswith('/') and not target.startswith('//')


def role_ttl_minutes(role: str) -> int:
    if role == 'owner':
        return app.config['OWNER_SESSION_LIFETIME_MINUTES']
    return app.config['SESSION_TOKEN_LIFETIME_MINUTES']


def role_jwt_ttl_minutes(role: str) -> int:
    if role == 'owner':
        return app.config['OWNER_JWT_LIFETIME_MINUTES']
    return app.config['JWT_LIFETIME_MINUTES']


def generate_student_code() -> str:
    for _ in range(25):
        candidate = f'BS-2026-{secrets.randbelow(9000) + 1000}'
        if not User.query.filter_by(student_code=candidate).first():
            return candidate
    return f'BS-2026-{secrets.token_hex(2).upper()}'


def create_user_session_and_jwt(user: User) -> tuple[UserSession, str, int]:
    """Создает серверную сессию в PostgreSQL и связанный с ней JWT (RFC 7519, HS256)."""
    token = secrets.token_urlsafe(32)
    jwt_ttl = role_jwt_ttl_minutes(user.role)
    jwt_token, jti, expires_in_sec = create_jwt_token(
        user_id=user.id,
        username=user.username,
        role=user.role,
        expires_minutes=jwt_ttl,
        secret_key=app.config['JWT_SECRET_KEY'],
    )
    now = utc_now()
    sess_ttl = role_ttl_minutes(user.role)
    user_sess = UserSession(
        user_id=user.id,
        token=token,
        jwt_jti=jti,
        created_at=now,
        expires_at=now + timedelta(minutes=sess_ttl),
        is_active=True,
        ip_address=client_ip(),
        user_agent=(request.user_agent.string[:250] if request.user_agent else 'unknown'),
    )
    db.session.add(user_sess)
    db.session.commit()
    return user_sess, jwt_token, expires_in_sec


def get_active_session() -> UserSession | None:
    if not current_user.is_authenticated:
        return None
    token = session.get('auth_token')
    if not token:
        return None
    user_sess = UserSession.query.filter_by(token=token, user_id=current_user.id).first()
    if not user_sess or not user_sess.is_active or user_sess.is_expired():
        return None
    return user_sess


def has_course_access(user: User, course_id: int) -> bool:
    if user.role in STAFF_ROLES:
        return True
    return Enrollment.query.filter_by(student_id=user.id, course_id=course_id).first() is not None


def apply_drm_headers(response, watermark_token: str):
    response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
    response.headers['Pragma'] = 'no-cache'
    response.headers['Expires'] = '0'
    response.headers['Content-Disposition'] = 'inline'
    response.headers['X-Content-Protection'] = 'DRM-Watermark-Active'
    response.headers['X-Watermark-Token'] = watermark_token
    return response


def is_lecture_rate_limited(user_id: int, lecture_id: int) -> bool:
    one_minute_ago = utc_now() - timedelta(minutes=1)
    recent_views = LectureAccessLog.query.filter(
        LectureAccessLog.student_id == user_id,
        LectureAccessLog.lecture_id == lecture_id,
        LectureAccessLog.access_type == 'stream_view',
        LectureAccessLog.accessed_at >= one_minute_ago,
    ).count()
    return recent_views >= LECTURE_RATE_LIMIT_PER_MIN


def find_user_by_login(login_id: str) -> User | None:
    ident = (login_id or '').strip().lower()
    if not ident:
        return None
    return User.query.filter(
        or_(func.lower(User.email) == ident, func.lower(User.username) == ident)
    ).first()


def record_failed_login(user: User | None, login_ident: str, source: str = 'WEB') -> tuple[bool, int]:
    """Фиксирует неудачную попытку входа. Возвращает (is_locked_now, remaining_attempts)."""
    max_attempts = app.config['MAX_FAILED_LOGIN_ATTEMPTS']
    lockout_min = app.config['LOGIN_LOCKOUT_MINUTES']
    if user is None:
        AuditLog.log_event(
            action='LOGIN_FAILED',
            details=f'[{source}] Неудачный вход: неизвестный идентификатор «{bleach.clean(login_ident, tags=[], strip=True)[:64]}».',
            status='WARNING',
            ip_address=client_ip(),
        )
        return False, 0

    user.failed_login_attempts = (user.failed_login_attempts or 0) + 1
    if user.failed_login_attempts >= max_attempts:
        user.locked_until = utc_now() + timedelta(minutes=lockout_min)
        db.session.commit()
        AuditLog.log_event(
            action='LOGIN_LOCKOUT',
            details=f'[{source}] Превышен лимит попыток ({max_attempts}). Учетная запись {user.username} заблокирована на {lockout_min} мин.',
            status='ALERT',
            user=user,
            ip_address=client_ip(),
        )
        return True, 0

    remaining = max_attempts - user.failed_login_attempts
    db.session.commit()
    AuditLog.log_event(
        action='LOGIN_FAILED',
        details=f'[{source}] Неверный пароль для {user.username}. Осталось попыток: {remaining}.',
        status='WARNING',
        user=user,
        ip_address=client_ip(),
    )
    return False, remaining


def require_jwt(lecture_for_log: Lecture | None = None):
    """Проверка заголовка Authorization: Bearer <JWT> и активности сессии по jti."""
    auth_header = request.headers.get('Authorization', '')
    if not auth_header.startswith('Bearer '):
        reason = 'Отсутствует заголовок Authorization: Bearer <token>.'
        AuditLog.log_event(
            action='JWT_REJECTED',
            details=f'{request.method} {request.path}: {reason}',
            status='WARNING',
            ip_address=client_ip(),
        )
        return None, None, (jsonify({'error': reason}), 401)

    raw_token = auth_header[7:].strip()
    try:
        payload = decode_jwt_token(raw_token, app.config['JWT_SECRET_KEY'])
    except ValueError as exc:
        reason = str(exc)
        AuditLog.log_event(
            action='JWT_REJECTED',
            details=f'{request.method} {request.path}: {reason}',
            status='WARNING',
            ip_address=client_ip(),
        )
        return None, None, (jsonify({'error': reason}), 401)

    jti = payload.get('jti')
    user_sess = UserSession.query.filter_by(jwt_jti=jti).first()
    if not user_sess or not user_sess.is_active or user_sess.is_expired():
        reason = 'Сессия JWT отозвана или истекла.'
        user_obj = user_sess.user if user_sess else None
        AuditLog.log_event(
            action='JWT_REJECTED',
            details=f'{request.method} {request.path}: {reason} (jti={str(jti)[:16]}...)',
            status='WARNING',
            user=user_obj,
            ip_address=client_ip(),
        )
        if lecture_for_log is not None and user_obj is not None:
            wm = generate_watermark_token(user_obj.student_code, lecture_for_log.id, str(jti or ''))
            db.session.add(
                LectureAccessLog(
                    student_id=user_obj.id,
                    lecture_id=lecture_for_log.id,
                    course_id=lecture_for_log.course_id,
                    jwt_jti=str(jti)[:64] if jti else None,
                    watermark_token=wm,
                    access_type='token_rejected',
                    client_ip=client_ip(),
                    duration_sec=0,
                )
            )
            db.session.commit()
        return None, None, (jsonify({'error': reason}), 401)

    try:
        sub_id = int(payload['sub'])
    except (TypeError, ValueError):
        AuditLog.log_event(
            action='JWT_REJECTED',
            details=f'{request.method} {request.path}: Некорректный идентификатор sub в JWT.',
            status='WARNING',
            ip_address=client_ip(),
        )
        return None, None, (jsonify({'error': 'Некорректный идентификатор пользователя в JWT.'}), 401)

    user = db.session.get(User, sub_id)
    if not user or user.id != user_sess.user_id:
        AuditLog.log_event(
            action='JWT_REJECTED',
            details=f'{request.method} {request.path}: Несоответствие владельца токена JWT.',
            status='WARNING',
            ip_address=client_ip(),
        )
        return None, None, (jsonify({'error': 'Пользователь токена не найден.'}), 401)

    return user, user_sess, None


# ---------------------------------------------------------------------------
# Глобальные перехватчики безопасности и контекст шаблонов
# ---------------------------------------------------------------------------

@app.after_request
def add_security_headers(response):
    response.headers.setdefault(
        'Content-Security-Policy',
        "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
        "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
        "img-src 'self' data:; font-src 'self' data: https://cdn.jsdelivr.net; "
        "connect-src 'self'; frame-ancestors 'self'; base-uri 'self'; form-action 'self'",
    )
    response.headers.setdefault('X-Content-Type-Options', 'nosniff')
    response.headers.setdefault('X-Frame-Options', 'SAMEORIGIN')
    response.headers.setdefault('Referrer-Policy', 'strict-origin-when-cross-origin')
    return response


@app.before_request
def check_active_server_session():
    if not current_user.is_authenticated:
        return None
    if request.path.startswith('/api/'):
        return None
    if request.endpoint in (None, 'static', 'login', 'register', 'logout'):
        return None

    token = session.get('auth_token')
    user_sess = UserSession.query.filter_by(token=token, user_id=current_user.id).first() if token else None
    if not user_sess or not user_sess.is_active or user_sess.is_expired():
        if user_sess and user_sess.is_active and user_sess.is_expired():
            user_sess.is_active = False
            db.session.commit()
        user_ref = current_user._get_current_object()
        AuditLog.log_event(
            action='SESSION_EXPIRED',
            details=f'Сессия пользователя {user_ref.username} истекла или была отозвана администратором.',
            status='WARNING',
            user=user_ref,
            ip_address=client_ip(),
        )
        logout_user()
        session.clear()
        flash('Срок действия вашей сессии истек или она была завершена. Выполните вход повторно.', 'warning')
        return redirect(url_for('login'))
    return None


@app.context_processor
def inject_session_context():
    return {'current_session': get_active_session()}


# ---------------------------------------------------------------------------
# Обработчики ошибок HTTP
# ---------------------------------------------------------------------------

@app.errorhandler(403)
def handle_forbidden(error):
    if request.path.startswith('/api/'):
        return jsonify({'error': getattr(error, 'description', 'Доступ запрещен.')}), 403
    AuditLog.log_event(
        action='ACCESS_DENIED_403',
        details=f'Отказ в доступе: {request.method} {request.path}',
        status='WARNING',
        user=current_user if current_user.is_authenticated else None,
        ip_address=client_ip(),
    )
    reason = getattr(error, 'description', None) or 'У вашей учетной записи недостаточно прав для просмотра этого ресурса.'
    return render_template('403.html', reason=reason), 403


@app.errorhandler(404)
def handle_not_found(error):
    if request.path.startswith('/api/'):
        return jsonify({'error': 'Ресурс не найден.'}), 404
    return render_template('404.html'), 404


@app.errorhandler(500)
def handle_internal_error(error):
    db.session.rollback()
    if request.path.startswith('/api/'):
        return jsonify({'error': 'Внутренняя ошибка сервера.'}), 500
    return render_template('500.html'), 500


# ---------------------------------------------------------------------------
# Публичные веб-маршруты и аутентификация
# ---------------------------------------------------------------------------

@app.route('/')
def index():
    courses_count = BusinessCourse.query.filter_by(is_active=True).count()
    lectures_count = Lecture.query.count()
    cases_count = BusinessCase.query.count()
    access_logs_count = LectureAccessLog.query.count()
    featured_courses = (
        BusinessCourse.query.options(joinedload(BusinessCourse.instructor))
        .filter_by(is_active=True)
        .order_by(BusinessCourse.id.asc())
        .limit(4)
        .all()
    )
    stats_by_category = (
        db.session.query(
            BusinessCourse.category.label('category'),
            func.count(BusinessCourse.id).label('count'),
        )
        .filter_by(is_active=True)
        .group_by(BusinessCourse.category)
        .order_by(func.count(BusinessCourse.id).desc(), BusinessCourse.category.asc())
        .all()
    )
    return render_template(
        'index.html',
        courses_count=courses_count,
        lectures_count=lectures_count,
        cases_count=cases_count,
        access_logs_count=access_logs_count,
        featured_courses=featured_courses,
        stats_by_category=stats_by_category,
    )


@app.route('/courses')
def courses():
    q = (request.args.get('q') or '').strip()
    category = (request.args.get('category') or '').strip()

    query = BusinessCourse.query.options(joinedload(BusinessCourse.instructor)).filter_by(is_active=True)
    if q:
        pattern = f'%{q}%'
        query = query.filter(
            or_(
                BusinessCourse.title.ilike(pattern),
                BusinessCourse.code.ilike(pattern),
                BusinessCourse.description.ilike(pattern),
            )
        )
    if category:
        query = query.filter(BusinessCourse.category == category)

    course_list = query.order_by(BusinessCourse.id.asc()).all()
    categories = [
        row[0]
        for row in db.session.query(BusinessCourse.category)
        .filter_by(is_active=True)
        .distinct()
        .order_by(BusinessCourse.category.asc())
        .all()
    ]
    enrolled_course_ids = set()
    if current_user.is_authenticated:
        enrolled_course_ids = {
            e.course_id
            for e in Enrollment.query.filter_by(student_id=current_user.id).all()
        }

    return render_template(
        'courses.html',
        courses=course_list,
        enrolled_course_ids=enrolled_course_ids,
        q=q,
        category=category,
        categories=categories,
    )


@app.route('/register', methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('cabinet'))

    form = RegisterForm()
    if form.validate_on_submit():
        username = form.username.data.strip()
        email = form.email.data.strip().lower()

        if User.query.filter(func.lower(User.username) == username.lower()).first():
            form.username.errors.append('Пользователь с таким логином уже зарегистрирован.')
            return render_template('register.html', form=form), 400
        if User.query.filter(func.lower(User.email) == email).first():
            form.email.errors.append('Пользователь с таким email уже зарегистрирован.')
            return render_template('register.html', form=form), 400

        full_name = sanitize_text(form.full_name.data, 'ФИО')
        company_name = sanitize_text(form.company_name.data, 'Компания') if form.company_name.data else None

        user = User(
            username=username,
            email=email,
            full_name=full_name,
            company_name=company_name,
            role='client',
            student_code=generate_student_code(),
        )
        user.phone = form.phone.data
        user.set_password(form.password.data)
        db.session.add(user)
        db.session.commit()

        AuditLog.log_event(
            action='USER_REGISTERED',
            details=f'Зарегистрирован новый слушатель {user.username} ({user.student_code}).',
            status='INFO',
            user=user,
            ip_address=client_ip(),
        )
        flash('Регистрация успешно завершена. Выполните вход в систему.', 'success')
        return redirect(url_for('login'))

    return render_template('register.html', form=form)


@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('cabinet'))

    form = LoginForm()
    if form.validate_on_submit():
        login_id = form.login_id.data.strip()
        password = form.password.data
        user = find_user_by_login(login_id)

        if user and user.is_locked:
            rem_sec = max(1, int((user.locked_until - utc_now()).total_seconds()))
            AuditLog.log_event(
                action='LOGIN_BLOCKED_LOCKED',
                details=f'Попытка входа в заблокированную учетную запись {user.username} (осталось {rem_sec} сек).',
                status='ALERT',
                user=user,
                ip_address=client_ip(),
            )
            flash(
                f'Учетная запись временно заблокирована из-за превышения попыток входа. Повторите через {rem_sec} сек.',
                'danger',
            )
            return render_template('login.html', form=form), 429

        if user and user.check_password(password):
            user.failed_login_attempts = 0
            user.locked_until = None
            db.session.commit()

            login_user(user)
            user_sess, jwt_token, _ = create_user_session_and_jwt(user)
            session['auth_token'] = user_sess.token
            session['jwt_token'] = jwt_token
            session.permanent = True

            AuditLog.log_event(
                action='LOGIN_SUCCESS',
                details=f'Успешный вход пользователя {user.username} (роль: {user.role}, jti={user_sess.jwt_jti[:12]}...).',
                status='INFO',
                user=user,
                ip_address=client_ip(),
            )
            flash(f'Добро пожаловать, {user.full_name}!', 'success')
            next_url = request.args.get('next')
            if is_safe_next_url(next_url):
                return redirect(next_url)
            return redirect(url_for('cabinet'))

        locked_now, remaining = record_failed_login(user, login_id, source='WEB')
        if locked_now:
            flash(
                f'Превышено количество неудачных попыток входа ({app.config["MAX_FAILED_LOGIN_ATTEMPTS"]}). '
                f'Учетная запись заблокирована на {app.config["LOGIN_LOCKOUT_MINUTES"]} мин.',
                'danger',
            )
            return render_template('login.html', form=form), 429

        if user is not None:
            flash(f'Неверный логин или пароль. Осталось попыток до блокировки: {remaining}.', 'danger')
        else:
            flash('Неверный логин или пароль.', 'danger')
        return render_template('login.html', form=form), 401

    return render_template('login.html', form=form)


@app.route('/logout', methods=['POST'])
@login_required
def logout():
    token = session.get('auth_token')
    if token:
        user_sess = UserSession.query.filter_by(token=token, user_id=current_user.id).first()
        if user_sess and user_sess.is_active:
            user_sess.is_active = False
            db.session.commit()

    user_ref = current_user._get_current_object()
    AuditLog.log_event(
        action='LOGOUT',
        details=f'Пользователь {user_ref.username} завершил сеанс работы.',
        status='INFO',
        user=user_ref,
        ip_address=client_ip(),
    )
    logout_user()
    session.clear()
    flash('Вы успешно вышли из системы.', 'info')
    return redirect(url_for('index'))


# ---------------------------------------------------------------------------
# Личный кабинет, курсы, защищенные лекции (DRM) и бизнес-кейсы
# ---------------------------------------------------------------------------

@app.route('/cabinet')
@login_required
def cabinet():
    enrollments = (
        Enrollment.query.options(joinedload(Enrollment.course).joinedload(BusinessCourse.instructor))
        .filter_by(student_id=current_user.id)
        .order_by(Enrollment.enrolled_at.desc())
        .all()
    )
    recent_submissions = (
        CaseSubmission.query.options(joinedload(CaseSubmission.business_case))
        .filter_by(student_id=current_user.id)
        .order_by(CaseSubmission.submitted_at.desc())
        .limit(10)
        .all()
    )
    recent_logs = (
        LectureAccessLog.query.options(
            joinedload(LectureAccessLog.lecture),
            joinedload(LectureAccessLog.course),
        )
        .filter_by(student_id=current_user.id)
        .order_by(LectureAccessLog.accessed_at.desc())
        .limit(15)
        .all()
    )
    curr_sess = get_active_session()
    now = utc_now()
    active_sessions_count = UserSession.query.filter(
        UserSession.user_id == current_user.id,
        UserSession.is_active.is_(True),
        UserSession.expires_at > now,
    ).count()
    avg_progress = (
        round(sum(e.progress_pct for e in enrollments) / len(enrollments))
        if enrollments
        else 0
    )

    return render_template(
        'cabinet.html',
        enrollments=enrollments,
        recent_submissions=recent_submissions,
        recent_logs=recent_logs,
        jwt_token=session.get('jwt_token'),
        jwt_jti=curr_sess.jwt_jti if curr_sess else None,
        jwt_expires_at=curr_sess.expires_at if curr_sess else None,
        active_sessions_count=active_sessions_count,
        avg_progress=avg_progress,
    )


@app.route('/cabinet/issue_jwt', methods=['POST'])
@login_required
def reissue_jwt():
    jwt_ttl = role_jwt_ttl_minutes(current_user.role)
    new_token, new_jti, _ = create_jwt_token(
        user_id=current_user.id,
        username=current_user.username,
        role=current_user.role,
        expires_minutes=jwt_ttl,
        secret_key=app.config['JWT_SECRET_KEY'],
    )
    curr_sess = get_active_session()
    if curr_sess:
        curr_sess.jwt_jti = new_jti
        curr_sess.expires_at = utc_now() + timedelta(minutes=role_ttl_minutes(current_user.role))
        db.session.commit()
    else:
        user_sess, new_token, _ = create_user_session_and_jwt(current_user)
        new_jti = user_sess.jwt_jti
        session['auth_token'] = user_sess.token

    session['jwt_token'] = new_token
    AuditLog.log_event(
        action='JWT_REISSUED',
        details=f'Перевыпущен JWT HS256 для {current_user.username} (jti={new_jti[:12]}...).',
        status='INFO',
        user=current_user,
        ip_address=client_ip(),
    )
    flash('Новый JWT-токен (HS256) успешно выпущен и привязан к текущей сессии.', 'success')
    return redirect(url_for('cabinet'))


@app.route('/courses/<int:course_id>/enroll', methods=['POST'])
@login_required
def enroll_course(course_id: int):
    course = db.get_or_404(BusinessCourse, course_id)
    if not course.is_active:
        abort(404)

    if current_user.role == 'client' and course.access_tier == 'executive':
        AuditLog.log_event(
            action='ENROLL_EXECUTIVE_DENIED',
            details=f'Попытка самостоятельного зачисления на закрытую программу {course.code}.',
            status='WARNING',
            user=current_user,
            ip_address=client_ip(),
        )
        flash('Программа уровня Executive закрыта для самостоятельного зачисления. Обратитесь в деканат.', 'danger')
        return render_template(
            '403.html',
            reason=f'Программа «{course.title}» ({course.code}) относится к уровню Executive и требует согласования дирекции.',
        ), 403

    existing = Enrollment.query.filter_by(student_id=current_user.id, course_id=course.id).first()
    if existing:
        flash(f'Вы уже зачислены на программу «{course.title}».', 'info')
        return redirect(url_for('courses'))

    db.session.add(
        Enrollment(
            student_id=current_user.id,
            course_id=course.id,
            status='active',
            progress_pct=0,
        )
    )
    db.session.commit()
    AuditLog.log_event(
        action='COURSE_ENROLLED',
        details=f'Слушатель {current_user.username} зачислен на программу {course.code}.',
        status='INFO',
        user=current_user,
        ip_address=client_ip(),
    )
    flash(f'Вы успешно зачислены на программу «{course.title}».', 'success')
    return redirect(url_for('cabinet'))


@app.route('/lectures')
@login_required
def lectures():
    is_staff = current_user.role in STAFF_ROLES
    all_courses = (
        BusinessCourse.query.options(
            joinedload(BusinessCourse.instructor),
            joinedload(BusinessCourse.lectures),
        )
        .filter_by(is_active=True)
        .order_by(BusinessCourse.id.asc())
        .all()
    )
    enrolled_course_ids = {
        e.course_id
        for e in Enrollment.query.filter_by(student_id=current_user.id).all()
    }

    courses_with_lectures = []
    for course in all_courses:
        course_lectures = sorted(course.lectures, key=lambda l: (l.module_number, l.id))
        courses_with_lectures.append(
            {
                'course': course,
                'lectures': course_lectures,
                'has_access': True if is_staff else (course.id in enrolled_course_ids),
            }
        )

    return render_template(
        'lectures.html',
        courses_with_lectures=courses_with_lectures,
        enrolled_course_ids=enrolled_course_ids,
        is_staff=is_staff,
    )


@app.route('/lectures/<int:lecture_id>/view')
@login_required
def view_lecture(lecture_id: int):
    lecture = db.get_or_404(Lecture, lecture_id)
    course = lecture.course

    if not has_course_access(current_user, lecture.course_id):
        AuditLog.log_event(
            action='IDOR_LECTURE_DENIED',
            details=f'Anti-IDOR: попытка несанкционированного доступа к лекции #{lecture.id} ({course.code}).',
            status='ALERT',
            user=current_user,
            ip_address=client_ip(),
        )
        abort(403, description='У вас нет активного зачисления на эту программу бизнес-школы.')

    if is_lecture_rate_limited(current_user.id, lecture.id):
        AuditLog.log_event(
            action='RATE_LIMIT_LECTURE',
            details=f'Превышен лимит просмотров ({LECTURE_RATE_LIMIT_PER_MIN}/мин) для лекции #{lecture.id}.',
            status='ALERT',
            user=current_user,
            ip_address=client_ip(),
        )
        return render_template(
            '403.html',
            reason=f'Превышен лимит защищенных просмотров лекции ({LECTURE_RATE_LIMIT_PER_MIN} обращений в минуту). Подождите минуту и повторите.',
        ), 429

    hmac_valid = lecture.verify_integrity()
    if not hmac_valid:
        AuditLog.log_event(
            action='LECTURE_HMAC_TAMPERED',
            details=f'Обнаружено нарушение HMAC-SHA256 подписи лекции #{lecture.id} ({course.code})!',
            status='ALERT',
            user=current_user,
            ip_address=client_ip(),
        )

    curr_sess = get_active_session()
    jwt_jti = curr_sess.jwt_jti if curr_sess else ''
    watermark_token = generate_watermark_token(current_user.student_code, lecture.id, jwt_jti)

    db.session.add(
        LectureAccessLog(
            student_id=current_user.id,
            lecture_id=lecture.id,
            course_id=lecture.course_id,
            jwt_jti=jwt_jti or None,
            watermark_token=watermark_token,
            access_type='stream_view',
            client_ip=client_ip(),
            duration_sec=0,
        )
    )
    db.session.commit()

    view_count = LectureAccessLog.query.filter_by(
        student_id=current_user.id,
        lecture_id=lecture.id,
        access_type='stream_view',
    ).count()

    resp = make_response(
        render_template(
            'lecture_viewer.html',
            lecture=lecture,
            course=course,
            watermark_token=watermark_token,
            hmac_valid=hmac_valid,
            jwt_jti=jwt_jti,
            protected_content=lecture.protected_content,
            view_count=view_count,
        )
    )
    return apply_drm_headers(resp, watermark_token)


@app.route('/lectures/<int:lecture_id>/download')
def download_lecture(lecture_id: int):
    lecture = db.get_or_404(Lecture, lecture_id)
    auth_header = request.headers.get('Authorization', '')
    is_bearer = auth_header.startswith('Bearer ')

    if is_bearer:
        user, curr_sess, err = require_jwt(lecture_for_log=lecture)
        if err:
            return err
    elif current_user.is_authenticated:
        user = current_user
        curr_sess = get_active_session()
    else:
        return login_manager.unauthorized()

    jwt_jti = curr_sess.jwt_jti if curr_sess else ''
    watermark_token = generate_watermark_token(user.student_code, lecture.id, jwt_jti)

    db.session.add(
        LectureAccessLog(
            student_id=user.id,
            lecture_id=lecture.id,
            course_id=lecture.course_id,
            jwt_jti=jwt_jti or None,
            watermark_token=watermark_token,
            access_type='download_blocked',
            client_ip=client_ip(),
            duration_sec=0,
        )
    )
    db.session.commit()

    reason = 'Прямое скачивание коммерческих материалов бизнес-школы строго запрещено политикой DRM. Попытка зафиксирована в журнале аудита.'
    AuditLog.log_event(
        action='DOWNLOAD_ATTEMPT_BLOCKED',
        details=f'Заблокирована попытка прямого скачивания лекции #{lecture.id} ({lecture.course.code}), wm={watermark_token}.',
        status='ALERT',
        user=user,
        ip_address=client_ip(),
    )
    if is_bearer:
        return apply_drm_headers(
            make_response(jsonify({
                'error': reason,
                'code': 'DRM_DOWNLOAD_BLOCKED',
                'lecture_id': lecture.id,
                'watermark_token': watermark_token,
            }), 403),
            watermark_token,
        )
    return render_template('403.html', reason=reason), 403


@app.route('/lectures/<int:lecture_id>/verify', methods=['POST'])
@login_required
def verify_lecture(lecture_id: int):
    if current_user.role not in STAFF_ROLES:
        abort(403, description='Проверка целостности материалов доступна только преподавателям и администраторам.')

    lecture = db.get_or_404(Lecture, lecture_id)
    ok = lecture.verify_integrity()
    AuditLog.log_event(
        action='LECTURE_INTEGRITY_VERIFIED',
        details=f'Проверка HMAC-SHA256 лекции #{lecture.id} ({lecture.course.code}): {"подтверждена" if ok else "НАРУШЕНА"}.',
        status='INFO' if ok else 'ALERT',
        user=current_user,
        ip_address=client_ip(),
    )
    if ok:
        flash(f'Целостность лекции «{lecture.title}» подтверждена (HMAC-SHA256 корректен).', 'success')
    else:
        flash(f'ВНИМАНИЕ: нарушена подпись HMAC-SHA256 лекции «{lecture.title}»!', 'danger')

    if is_safe_next_url(request.form.get('next')):
        return redirect(request.form.get('next'))
    return redirect(url_for('view_lecture', lecture_id=lecture.id))


@app.route('/cases')
@login_required
def cases():
    is_staff = current_user.role in STAFF_ROLES
    all_cases = (
        BusinessCase.query.options(joinedload(BusinessCase.course))
        .order_by(BusinessCase.course_id.asc(), BusinessCase.id.asc())
        .all()
    )
    enrolled_course_ids = {
        e.course_id
        for e in Enrollment.query.filter_by(student_id=current_user.id).all()
    }
    my_subs = {
        s.case_id: s
        for s in CaseSubmission.query.filter_by(student_id=current_user.id).all()
    }

    cases_info = []
    for biz_case in all_cases:
        cases_info.append(
            {
                'case': biz_case,
                'has_access': True if is_staff else (biz_case.course_id in enrolled_course_ids),
                'my_submission': my_subs.get(biz_case.id),
            }
        )

    return render_template('cases.html', cases_info=cases_info, is_staff=is_staff)


@app.route('/cases/<int:case_id>', methods=['GET', 'POST'])
@login_required
def case_detail(case_id: int):
    biz_case = db.get_or_404(BusinessCase, case_id)
    course = biz_case.course
    is_staff = current_user.role in STAFF_ROLES
    access_ok = has_course_access(current_user, biz_case.course_id)

    if not access_ok:
        AuditLog.log_event(
            action='IDOR_CASE_DENIED',
            details=f'Anti-IDOR: попытка несанкционированного доступа к бизнес-кейсу #{biz_case.id} ({biz_case.case_code}).',
            status='ALERT',
            user=current_user,
            ip_address=client_ip(),
        )
        abort(403, description='У вас нет активного зачисления на программу, к которой относится данный бизнес-кейс.')

    my_submission = CaseSubmission.query.filter_by(case_id=biz_case.id, student_id=current_user.id).first()
    form = CaseSubmissionForm()
    review_form = CaseReviewForm()

    if form.validate_on_submit():
        clean_solution = sanitize_text(form.solution_text.data, 'решение кейса')
        if my_submission:
            my_submission.solution_text = clean_solution
            my_submission.status = 'submitted'
            my_submission.submitted_at = utc_now()
            my_submission.sign()
            sub = my_submission
        else:
            sub = CaseSubmission(
                case_id=biz_case.id,
                student_id=current_user.id,
                status='submitted',
                submitted_at=utc_now(),
            )
            sub.solution_text = clean_solution
            sub.sign()
            db.session.add(sub)
        db.session.commit()

        AuditLog.log_event(
            action='CASE_SUBMITTED',
            details=f'Сохранено зашифрованное решение кейса {biz_case.case_code} (HMAC-SHA256 подписан).',
            status='INFO',
            user=current_user,
            ip_address=client_ip(),
        )
        flash('Решение кейса зашифровано (Fernet), подписано HMAC-SHA256 и отправлено на проверку.', 'success')
        return redirect(url_for('case_detail', case_id=biz_case.id))

    if request.method == 'GET' and my_submission:
        form.solution_text.data = my_submission.solution_text

    # Фиксируем обращение к защищенному кейсу, если у курса есть хотя бы одна лекция
    first_lecture = Lecture.query.filter_by(course_id=course.id).order_by(Lecture.module_number.asc()).first()
    if request.method == 'GET' and first_lecture:
        curr_sess = get_active_session()
        jti = curr_sess.jwt_jti if curr_sess else ''
        wm = generate_watermark_token(current_user.student_code, first_lecture.id, jti)
        db.session.add(
            LectureAccessLog(
                student_id=current_user.id,
                lecture_id=first_lecture.id,
                course_id=course.id,
                jwt_jti=jti or None,
                watermark_token=wm,
                access_type='case_view',
                client_ip=client_ip(),
                duration_sec=0,
            )
        )
        db.session.commit()

    all_submissions = []
    if is_staff:
        all_submissions = (
            CaseSubmission.query.options(joinedload(CaseSubmission.student), joinedload(CaseSubmission.reviewer))
            .filter_by(case_id=biz_case.id)
            .order_by(CaseSubmission.submitted_at.desc())
            .all()
        )

    hmac_valid = my_submission.verify_integrity() if my_submission else True
    return render_template(
        'case_detail.html',
        biz_case=biz_case,
        course=course,
        my_submission=my_submission,
        all_submissions=all_submissions,
        form=form,
        review_form=review_form,
        is_staff=is_staff,
        has_access=access_ok,
        hmac_valid=hmac_valid,
    )


@app.route('/cases/submission/<int:sub_id>/review', methods=['POST'])
@login_required
def review_submission(sub_id: int):
    if current_user.role not in STAFF_ROLES:
        abort(403, description='Проверка решений кейсов доступна только преподавателям и администраторам.')

    sub = db.get_or_404(CaseSubmission, sub_id)
    form = CaseReviewForm()
    if form.validate_on_submit():
        max_score = sub.business_case.max_score or 100
        if form.score.data > max_score:
            flash(f'Оценка не может превышать максимальный балл кейса ({max_score}).', 'danger')
            return redirect(url_for('case_detail', case_id=sub.case_id))

        sub.score = form.score.data
        sub.status = form.status.data
        sub.instructor_feedback = sanitize_text(form.instructor_feedback.data, 'комментарий преподавателя')
        sub.reviewer_id = current_user.id
        sub.reviewed_at = utc_now()
        sub.sign()
        db.session.commit()

        AuditLog.log_event(
            action='CASE_REVIEWED',
            details=f'Проверено решение #{sub.id} ({sub.business_case.case_code}): статус={sub.status}, балл={sub.score}.',
            status='INFO',
            user=current_user,
            ip_address=client_ip(),
        )
        flash('Оценка и отзыв сохранены, имитовставка HMAC-SHA256 обновлена.', 'success')
    else:
        flash('Проверьте корректность заполнения формы оценки.', 'danger')

    return redirect(url_for('case_detail', case_id=sub.case_id))


# ---------------------------------------------------------------------------
# Профиль пользователя
# ---------------------------------------------------------------------------

@app.route('/profile', methods=['GET', 'POST'])
@login_required
def profile():
    form = ProfileUpdateForm()
    pw_form = ChangePasswordForm()

    if form.validate_on_submit():
        current_user.full_name = sanitize_text(form.full_name.data, 'ФИО')
        current_user.phone = form.phone.data
        current_user.company_name = sanitize_text(form.company_name.data, 'Компания') if form.company_name.data else None
        db.session.commit()

        AuditLog.log_event(
            action='PROFILE_UPDATED',
            details=f'Пользователь {current_user.username} обновил контактные данные (телефон зашифрован Fernet).',
            status='INFO',
            user=current_user,
            ip_address=client_ip(),
        )
        flash('Профиль успешно обновлен.', 'success')
        return redirect(url_for('profile'))

    if request.method == 'GET':
        form.full_name.data = current_user.full_name
        form.phone.data = current_user.phone if current_user.phone != '[ошибка расшифровки]' else ''
        form.company_name.data = current_user.company_name or ''

    enrollments_count = Enrollment.query.filter_by(student_id=current_user.id).count()
    submissions_count = CaseSubmission.query.filter_by(student_id=current_user.id).count()

    return render_template(
        'profile.html',
        form=form,
        pw_form=pw_form,
        enrollments_count=enrollments_count,
        submissions_count=submissions_count,
    )


@app.route('/profile/change_password', methods=['POST'])
@login_required
def change_password():
    pw_form = ChangePasswordForm()
    if pw_form.validate_on_submit():
        if not current_user.check_password(pw_form.current_password.data):
            AuditLog.log_event(
                action='PASSWORD_CHANGE_FAILED',
                details=f'Неверный текущий пароль при попытке смены пароля ({current_user.username}).',
                status='WARNING',
                user=current_user,
                ip_address=client_ip(),
            )
            flash('Текущий пароль указан неверно.', 'danger')
            return redirect(url_for('profile'))

        if current_user.check_password(pw_form.new_password.data):
            flash('Новый пароль должен отличаться от текущего.', 'warning')
            return redirect(url_for('profile'))

        current_user.set_password(pw_form.new_password.data)
        db.session.commit()
        AuditLog.log_event(
            action='PASSWORD_CHANGED',
            details=f'Пользователь {current_user.username} изменил пароль (PBKDF2-HMAC-SHA256).',
            status='INFO',
            user=current_user,
            ip_address=client_ip(),
        )
        flash('Пароль успешно изменен.', 'success')
    else:
        for field_errors in pw_form.errors.values():
            for err in field_errors:
                flash(err, 'danger')
                break
            break

    return redirect(url_for('profile'))


# ---------------------------------------------------------------------------
# Панель администратора ИБ и директора
# ---------------------------------------------------------------------------

def _require_admin():
    if current_user.role not in ADMIN_ROLES:
        abort(403, description='Раздел администрирования доступен только администратору ИБ и директору.')


@app.route('/admin')
@login_required
def admin_panel():
    _require_admin()
    now = utc_now()
    access_logs_total = LectureAccessLog.query.count()
    security_blocks_total = LectureAccessLog.query.filter(
        LectureAccessLog.access_type.in_(('download_blocked', 'copy_blocked', 'token_rejected'))
    ).count()
    users_total = User.query.count()
    stats = {
        'users': users_total,
        'users_count': users_total,
        'courses_count': BusinessCourse.query.count(),
        'lectures_count': Lecture.query.count(),
        'cases_count': BusinessCase.query.count(),
        'submissions_count': CaseSubmission.query.count(),
        'enrollments_count': Enrollment.query.count(),
        'access_logs': access_logs_total,
        'logs_count': access_logs_total,
        'access_logs_count': access_logs_total,
        'active_sessions_count': UserSession.query.filter(
            UserSession.is_active.is_(True),
            UserSession.expires_at > now,
        ).count(),
        'audit_logs_count': AuditLog.query.count(),
        'blocked_downloads': security_blocks_total,
        'security_blocks': security_blocks_total,
        'security_blocks_count': security_blocks_total,
        'locked_users_count': User.query.filter(User.locked_until > now).count(),
    }

    users = User.query.order_by(User.id.asc()).all()
    sessions = (
        UserSession.query.options(joinedload(UserSession.user))
        .order_by(UserSession.created_at.desc())
        .limit(50)
        .all()
    )
    audit_logs = AuditLog.query.order_by(AuditLog.id.desc()).limit(100).all()
    audit_ok, audit_count, audit_msg = AuditLog.verify_chain()

    analytics_rows = [
        dict(row)
        for row in db.session.execute(text('SELECT * FROM v_course_analytics_2026')).mappings().all()
    ]
    drm_events = (
        LectureAccessLog.query.options(
            joinedload(LectureAccessLog.student),
            joinedload(LectureAccessLog.lecture),
            joinedload(LectureAccessLog.course),
        )
        .filter(LectureAccessLog.access_type.in_(('download_blocked', 'copy_blocked', 'token_rejected')))
        .order_by(LectureAccessLog.accessed_at.desc())
        .limit(30)
        .all()
    )
    pw_form = AdminPasswordResetForm()

    return render_template(
        'admin.html',
        stats=stats,
        users=users,
        sessions=sessions,
        audit_logs=audit_logs,
        audit_ok=audit_ok,
        audit_count=audit_count,
        audit_msg=audit_msg,
        analytics_rows=analytics_rows,
        drm_events=drm_events,
        pw_form=pw_form,
    )


@app.route('/admin/verify_audit_chain', methods=['POST'])
@login_required
def verify_audit_chain():
    _require_admin()
    ok, count, msg = AuditLog.verify_chain()
    AuditLog.log_event(
        action='AUDIT_CHAIN_VERIFIED',
        details=f'Ручная проверка цепочки SHA-256: {msg}',
        status='INFO' if ok else 'ALERT',
        user=current_user,
        ip_address=client_ip(),
    )
    flash(msg, 'success' if ok else 'danger')
    return redirect(url_for('admin_panel'))


@app.route('/admin/verify_all_lectures', methods=['POST'])
@login_required
def verify_all_lectures():
    _require_admin()
    all_lectures = Lecture.query.order_by(Lecture.id.asc()).all()
    failed = [l.id for l in all_lectures if not l.verify_integrity()]
    if not failed:
        msg = f'Проверено лекций: {len(all_lectures)}. Все подписи HMAC-SHA256 корректны.'
        status = 'INFO'
        category = 'success'
    else:
        msg = f'Обнаружено нарушение HMAC-SHA256 в лекциях с ID: {failed}.'
        status = 'ALERT'
        category = 'danger'

    AuditLog.log_event(
        action='ALL_LECTURES_VERIFIED',
        details=msg,
        status=status,
        user=current_user,
        ip_address=client_ip(),
    )
    flash(msg, category)
    return redirect(url_for('admin_panel'))


@app.route('/admin/users/<int:user_id>/logout', methods=['POST'])
@login_required
def admin_logout_user(user_id: int):
    _require_admin()
    target = db.get_or_404(User, user_id)
    if not current_user.can_logout_user(target):
        abort(403, description='Недостаточно полномочий для завершения сессий этой учетной записи.')

    active_sessions = UserSession.query.filter_by(user_id=target.id, is_active=True).all()
    for s in active_sessions:
        s.is_active = False
    db.session.commit()
    AuditLog.log_event(
        action='ADMIN_FORCE_LOGOUT',
        details=f'Отозвано активных сессий пользователя {target.username}: {len(active_sessions)}.',
        status='WARNING',
        user=current_user,
        ip_address=client_ip(),
    )
    flash(f'Все активные сессии пользователя {target.username} отозваны ({len(active_sessions)}).', 'success')
    return redirect(url_for('admin_panel'))


@app.route('/admin/users/<int:user_id>/unlock', methods=['POST'])
@login_required
def admin_unlock_user(user_id: int):
    _require_admin()
    target = db.get_or_404(User, user_id)
    if not current_user.can_manage_user(target):
        abort(403, description='Недостаточно полномочий для разблокировки этой учетной записи.')

    target.failed_login_attempts = 0
    target.locked_until = None
    db.session.commit()
    AuditLog.log_event(
        action='ADMIN_UNLOCK_USER',
        details=f'Снята блокировка входа для учетной записи {target.username}.',
        status='INFO',
        user=current_user,
        ip_address=client_ip(),
    )
    flash(f'Учетная запись {target.username} разблокирована.', 'success')
    return redirect(url_for('admin_panel'))


@app.route('/admin/users/<int:user_id>/change_password', methods=['POST'])
@login_required
def admin_change_password(user_id: int):
    _require_admin()
    target = db.get_or_404(User, user_id)
    if not current_user.can_manage_user(target):
        abort(403, description='Недостаточно полномочий для смены пароля этой учетной записи.')

    form = AdminPasswordResetForm()
    if form.validate_on_submit():
        target.set_password(form.new_password.data)
        target.failed_login_attempts = 0
        target.locked_until = None
        db.session.commit()
        AuditLog.log_event(
            action='ADMIN_RESET_PASSWORD',
            details=f'Сброшен пароль для пользователя {target.username}.',
            status='WARNING',
            user=current_user,
            ip_address=client_ip(),
        )
        flash(f'Пароль для {target.username} успешно обновлен.', 'success')
    else:
        for errs in form.errors.values():
            for err in errs:
                flash(err, 'danger')
                break
            break
    return redirect(url_for('admin_panel'))


@app.route('/admin/users/<int:user_id>/change_role', methods=['POST'])
@login_required
def admin_change_role(user_id: int):
    if not current_user.is_owner:
        abort(403, description='Изменение ролей RBAC разрешено исключительно директору (owner).')

    target = db.get_or_404(User, user_id)
    new_role = (request.form.get('role') or '').strip()
    if new_role not in ROLES or new_role == 'guest':
        flash('Указана недопустимая роль.', 'danger')
        return redirect(url_for('admin_panel'))
    if target.id == current_user.id and new_role != 'owner':
        flash('Директор не может понизить собственную роль.', 'warning')
        return redirect(url_for('admin_panel'))

    old_role = target.role
    target.role = new_role
    db.session.commit()
    AuditLog.log_event(
        action='ADMIN_CHANGE_ROLE',
        details=f'Изменена роль пользователя {target.username}: {old_role} -> {new_role}.',
        status='WARNING',
        user=current_user,
        ip_address=client_ip(),
    )
    flash(f'Роль пользователя {target.username} изменена на {new_role}.', 'success')
    return redirect(url_for('admin_panel'))


@app.route('/admin/users/<int:user_id>/delete', methods=['POST'])
@login_required
def admin_delete_user(user_id: int):
    _require_admin()
    target = db.get_or_404(User, user_id)
    if not current_user.can_delete_user(target):
        abort(403, description='Недостаточно полномочий для удаления этой учетной записи.')

    if BusinessCourse.query.filter_by(instructor_id=target.id).first():
        flash(f'Нельзя удалить преподавателя {target.username}: за ним закреплены учебные программы.', 'warning')
        return redirect(url_for('admin_panel'))

    deleted_name = target.username
    db.session.delete(target)
    db.session.commit()
    AuditLog.log_event(
        action='ADMIN_DELETE_USER',
        details=f'Удалена учетная запись {deleted_name}.',
        status='ALERT',
        user=current_user,
        ip_address=client_ip(),
    )
    flash(f'Учетная запись {deleted_name} удалена.', 'success')
    return redirect(url_for('admin_panel'))


@app.route('/admin/sessions/<int:session_id>/revoke', methods=['POST'])
@login_required
def revoke_session(session_id: int):
    _require_admin()
    sess = db.get_or_404(UserSession, session_id)
    if not current_user.can_logout_user(sess.user):
        abort(403, description='Недостаточно полномочий для отзыва этой сессии.')

    sess.is_active = False
    db.session.commit()
    AuditLog.log_event(
        action='ADMIN_REVOKE_SESSION',
        details=f'Отозвана сессия #{sess.id} пользователя {sess.user.username} (jti={sess.jwt_jti[:12]}...).',
        status='WARNING',
        user=current_user,
        ip_address=client_ip(),
    )
    flash(f'Сессия #{sess.id} ({sess.user.username}) успешно отозвана.', 'success')
    return redirect(url_for('admin_panel'))


# ---------------------------------------------------------------------------
# JWT REST API (UTF-8 без \uXXXX, Bearer HS256, проверка отзыва по jti)
# ---------------------------------------------------------------------------

@app.route('/api/auth/token', methods=['POST'])
@csrf.exempt
def api_auth_token():
    data = request.get_json(silent=True) or {}
    login_id = (data.get('login') or data.get('login_id') or data.get('email') or '').strip()
    password = data.get('password') or ''

    if not login_id or not password:
        return jsonify({'error': 'Укажите поля login (или email) и password.'}), 400

    user = find_user_by_login(login_id)
    if user and user.is_locked:
        rem_sec = max(1, int((user.locked_until - utc_now()).total_seconds()))
        AuditLog.log_event(
            action='LOGIN_BLOCKED_LOCKED',
            details=f'[API] Попытка выпуска JWT для заблокированной учетной записи {user.username}.',
            status='ALERT',
            user=user,
            ip_address=client_ip(),
        )
        return jsonify({'error': f'Учетная запись временно заблокирована. Повторите через {rem_sec} сек.'}), 429

    if not user or not user.check_password(password):
        locked_now, remaining = record_failed_login(user, login_id, source='API')
        if locked_now:
            return jsonify({'error': f'Превышен лимит попыток входа. Учетная запись заблокирована на {app.config["LOGIN_LOCKOUT_MINUTES"]} мин.'}), 429
        return jsonify({'error': 'Неверный логин или пароль.', 'remaining_attempts': remaining if user else None}), 401

    user.failed_login_attempts = 0
    user.locked_until = None
    db.session.commit()

    user_sess, jwt_token, expires_in_sec = create_user_session_and_jwt(user)
    AuditLog.log_event(
        action='JWT_ISSUED',
        details=f'[API] Выпущен JWT HS256 для {user.username} (jti={user_sess.jwt_jti[:12]}..., ttl={expires_in_sec}с).',
        status='INFO',
        user=user,
        ip_address=client_ip(),
    )
    return jsonify(
        {
            'access_token': jwt_token,
            'token_type': 'Bearer',
            'jti': user_sess.jwt_jti,
            'expires_in': expires_in_sec,
            'role': user.role,
            'username': user.username,
            'student_code': user.student_code,
        }
    ), 200


@app.route('/api/auth/revoke', methods=['POST'])
@csrf.exempt
def api_auth_revoke():
    user, user_sess, err = require_jwt()
    if err:
        return err

    user_sess.is_active = False
    db.session.commit()
    AuditLog.log_event(
        action='JWT_REVOKED',
        details=f'[API] Отозван JWT-токен пользователя {user.username} (jti={user_sess.jwt_jti[:12]}...).',
        status='INFO',
        user=user,
        ip_address=client_ip(),
    )
    return jsonify({'status': 'revoked', 'jti': user_sess.jwt_jti}), 200


@app.route('/api/auth/me', methods=['GET'])
@csrf.exempt
def api_auth_me():
    user, user_sess, err = require_jwt()
    if err:
        return err

    return jsonify(
        {
            'id': user.id,
            'username': user.username,
            'full_name': user.full_name,
            'role': user.role,
            'student_code': user.student_code,
            'masked_phone': user.masked_phone,
            'jti': user_sess.jwt_jti,
            'expires_at': user_sess.expires_at.isoformat(timespec='seconds'),
        }
    ), 200


@app.route('/api/courses', methods=['GET'])
def api_courses():
    items = (
        BusinessCourse.query.options(joinedload(BusinessCourse.instructor))
        .filter_by(is_active=True)
        .order_by(BusinessCourse.id.asc())
        .all()
    )
    return jsonify(
        [
            {
                'id': c.id,
                'code': c.code,
                'title': c.title,
                'category': c.category,
                'instructor': c.instructor.full_name if c.instructor else None,
                'duration_hours': c.duration_hours,
                'tuition_fee': float(c.tuition_fee or 0),
                'access_tier': c.access_tier,
                'description': c.description,
            }
            for c in items
        ]
    ), 200


@app.route('/api/lectures/<int:lecture_id>/stream', methods=['GET'])
@csrf.exempt
def api_lecture_stream(lecture_id: int):
    lecture = db.session.get(Lecture, lecture_id)
    if not lecture:
        return jsonify({'error': 'Лекция не найдена.'}), 404

    user, user_sess, err = require_jwt(lecture_for_log=lecture)
    if err:
        return err

    if not has_course_access(user, lecture.course_id):
        AuditLog.log_event(
            action='IDOR_LECTURE_DENIED',
            details=f'[API] Anti-IDOR: отказ в доступе к лекции #{lecture.id} ({lecture.course.code}) для {user.username}.',
            status='ALERT',
            user=user,
            ip_address=client_ip(),
        )
        return jsonify({'error': 'Доступ к материалу закрыт: отсутствует зачисление на данную программу.'}), 403

    if is_lecture_rate_limited(user.id, lecture.id):
        return jsonify({'error': f'Превышен лимит обращений ({LECTURE_RATE_LIMIT_PER_MIN} в минуту).'}), 429

    hmac_valid = lecture.verify_integrity()
    wm = generate_watermark_token(user.student_code, lecture.id, user_sess.jwt_jti)
    db.session.add(
        LectureAccessLog(
            student_id=user.id,
            lecture_id=lecture.id,
            course_id=lecture.course_id,
            jwt_jti=user_sess.jwt_jti,
            watermark_token=wm,
            access_type='stream_view',
            client_ip=client_ip(),
            duration_sec=0,
        )
    )
    db.session.commit()

    resp = make_response(
        jsonify(
            {
                'id': lecture.id,
                'course_code': lecture.course.code,
                'title': lecture.title,
                'module_number': lecture.module_number,
                'classification': lecture.material_classification,
                'watermark_token': wm,
                'hmac_valid': hmac_valid,
                'jwt_jti': user_sess.jwt_jti,
                'content': lecture.protected_content,
            }
        ),
        200,
    )
    return apply_drm_headers(resp, wm)


@app.route('/api/cases/<int:case_id>', methods=['GET'])
@csrf.exempt
def api_case_detail(case_id: int):
    biz_case = db.session.get(BusinessCase, case_id)
    if not biz_case:
        return jsonify({'error': 'Бизнес-кейс не найден.'}), 404

    user, user_sess, err = require_jwt()
    if err:
        return err

    if not has_course_access(user, biz_case.course_id):
        AuditLog.log_event(
            action='IDOR_CASE_DENIED',
            details=f'[API] Anti-IDOR: отказ в доступе к кейсу #{biz_case.id} ({biz_case.case_code}) для {user.username}.',
            status='ALERT',
            user=user,
            ip_address=client_ip(),
        )
        return jsonify({'error': 'Доступ к кейсу закрыт: отсутствует зачисление на данную программу.'}), 403

    return jsonify(
        {
            'id': biz_case.id,
            'case_code': biz_case.case_code,
            'course_code': biz_case.course.code,
            'title': biz_case.title,
            'industry': biz_case.industry,
            'difficulty': biz_case.difficulty,
            'max_score': biz_case.max_score,
            'deadline_date': biz_case.deadline_date.isoformat() if biz_case.deadline_date else None,
            'brief': biz_case.case_brief,
        }
    ), 200


@app.route('/api/student/cabinet', methods=['GET'])
@csrf.exempt
def api_student_cabinet():
    user, user_sess, err = require_jwt()
    if err:
        return err

    enrollments = (
        Enrollment.query.options(joinedload(Enrollment.course))
        .filter_by(student_id=user.id)
        .order_by(Enrollment.course_id.asc())
        .all()
    )
    submissions_count = CaseSubmission.query.filter_by(student_id=user.id).count()

    return jsonify(
        {
            'user': {
                'id': user.id,
                'username': user.username,
                'full_name': user.full_name,
                'role': user.role,
                'student_code': user.student_code,
                'masked_phone': user.masked_phone,
                'company_name': user.company_name,
            },
            'enrollments': [
                {
                    'course_id': e.course_id,
                    'course_code': e.course.code,
                    'course_title': e.course.title,
                    'status': e.status,
                    'progress_pct': e.progress_pct,
                }
                for e in enrollments
            ],
            'submissions_count': submissions_count,
            'jti': user_sess.jwt_jti,
        }
    ), 200


@app.route('/api/security/content-violation', methods=['POST'])
@csrf.exempt
def api_content_violation():
    user = None
    jti = ''
    if request.headers.get('Authorization', '').startswith('Bearer '):
        jwt_user, jwt_sess, err = require_jwt()
        if err:
            return err
        user = jwt_user
        jti = jwt_sess.jwt_jti
    elif current_user.is_authenticated:
        user = current_user._get_current_object()
        curr_sess = get_active_session()
        jti = curr_sess.jwt_jti if curr_sess else ''
    else:
        return jsonify({'error': 'Требуется авторизация.'}), 401

    data = request.get_json(silent=True) or {}
    lecture_id = data.get('lecture_id')
    violation_type = sanitize_text(str(data.get('violation_type') or 'copy_attempt'), 'violation_type')[:60]
    details = sanitize_text(str(data.get('details') or ''), 'details')[:300]

    lecture = None
    if lecture_id is not None:
        try:
            lecture = db.session.get(Lecture, int(lecture_id))
        except (TypeError, ValueError):
            lecture = None

    if lecture is not None:
        wm = generate_watermark_token(user.student_code, lecture.id, jti)
        db.session.add(
            LectureAccessLog(
                student_id=user.id,
                lecture_id=lecture.id,
                course_id=lecture.course_id,
                jwt_jti=jti or None,
                watermark_token=wm,
                access_type='copy_blocked',
                client_ip=client_ip(),
                duration_sec=0,
            )
        )
        db.session.commit()

    AuditLog.log_event(
        action='CONTENT_COPY_ATTEMPT',
        details=f'Заблокировано событие DRM ({violation_type}) на лекции #{lecture.id if lecture else "N/A"}: {details}'.strip(),
        status='WARNING',
        user=user,
        ip_address=client_ip(),
    )
    return jsonify({'status': 'logged'}), 200


if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5000, debug=False)
