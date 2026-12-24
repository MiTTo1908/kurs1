import hashlib
import json
from datetime import datetime, timezone
from flask_login import UserMixin
from werkzeug.security import generate_password_hash, check_password_hash

from extensions import db
from encryption import (
    encrypt_data,
    decrypt_data,
    compute_hmac,
    verify_hmac,
    mask_phone,
)

# Пять уровней ролевой модели RBAC
ROLES = ('guest', 'client', 'worker', 'admin', 'owner')


def utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(UserMixin, db.Model):
    """Учетная запись пользователя ИС «Бизнес-школа» (BizSchoolPro)."""

    __tablename__ = 'users'

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(32), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    full_name = db.Column(db.String(120), nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(20), nullable=False, default='client')  # client / worker / admin / owner

    # Телефон хранится в зашифрованном виде (Fernet AES-128-CBC + HMAC-SHA256)
    _phone = db.Column('phone', db.String(512))
    company_name = db.Column(db.String(150), nullable=True)
    student_code = db.Column(db.String(24), unique=True, nullable=False, index=True)  # BS-2026-XXXX

    # Защита от перебора паролей (брутфорса)
    failed_login_attempts = db.Column(db.Integer, nullable=False, default=0)
    locked_until = db.Column(db.DateTime, nullable=True)

    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)

    @property
    def phone(self):
        return decrypt_data(self._phone)

    @phone.setter
    def phone(self, value):
        self._phone = encrypt_data(value)

    @property
    def masked_phone(self):
        return mask_phone(self.phone)

    def set_password(self, password: str):
        # PBKDF2-HMAC-SHA256 с 600 000 итерациями и криптостойкой солью 16 байт
        self.password_hash = generate_password_hash(password, method='pbkdf2:sha256:600000', salt_length=16)

    def check_password(self, password: str) -> bool:
        return check_password_hash(self.password_hash, password)

    @property
    def is_locked(self) -> bool:
        return self.locked_until is not None and self.locked_until > utc_now()

    @property
    def is_admin(self) -> bool:
        return self.role in ('admin', 'owner')

    @property
    def is_owner(self) -> bool:
        return self.role == 'owner'

    @property
    def role_label(self) -> str:
        return {
            'guest': 'Гость',
            'client': 'Студент MBA',
            'worker': 'Преподаватель',
            'admin': 'Администратор ИБ',
            'owner': 'Директор',
        }.get(self.role, self.role)

    def can_manage_user(self, target_user) -> bool:
        """
        Иерархия управления учетными записями и паролями:
        - owner управляет всеми учетными записями;
        - admin управляет собой и ролями client / worker, но не другими admin и owner.
        """
        if self.role == 'owner':
            return True
        if self.role == 'admin':
            if target_user.id == self.id:
                return True
            return target_user.role not in ('admin', 'owner')
        return False

    def can_delete_user(self, target_user) -> bool:
        if self.role == 'owner':
            return target_user.id != self.id
        if self.role == 'admin':
            if target_user.id == self.id:
                return False
            return target_user.role not in ('admin', 'owner')
        return False

    def can_logout_user(self, target_user) -> bool:
        if self.role == 'owner':
            return True
        if self.role == 'admin':
            if target_user.id == self.id:
                return True
            return target_user.role not in ('admin', 'owner')
        return False


class BusinessCourse(db.Model):
    """Учебная программа / курс бизнес-школы."""

    __tablename__ = 'business_courses'

    id = db.Column(db.Integer, primary_key=True)
    code = db.Column(db.String(32), unique=True, nullable=False, index=True)
    title = db.Column(db.String(160), nullable=False)
    category = db.Column(db.String(80), nullable=False, index=True)
    instructor_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    duration_hours = db.Column(db.Integer, nullable=False, default=36)
    tuition_fee = db.Column(db.Numeric(12, 2), nullable=False, default=0)
    access_tier = db.Column(db.String(20), nullable=False, default='standard')  # standard / executive
    description = db.Column(db.Text)
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)

    instructor = db.relationship('User', foreign_keys=[instructor_id], backref='led_courses')


class Lecture(db.Model):
    """Защищенный лекционный модуль с шифрованием Fernet и подписью HMAC-SHA256."""

    __tablename__ = 'lectures'

    id = db.Column(db.Integer, primary_key=True)
    course_id = db.Column(db.Integer, db.ForeignKey('business_courses.id', ondelete='CASCADE'), nullable=False, index=True)
    author_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    module_number = db.Column(db.Integer, nullable=False, default=1)
    title = db.Column(db.String(200), nullable=False)
    summary = db.Column(db.Text)

    # Контент коммерческого материала хранится в БД строго в зашифрованном виде (Fernet)
    _protected_content = db.Column('protected_content_enc', db.Text, nullable=False)
    material_classification = db.Column(db.String(30), nullable=False, default='commercial')  # commercial / confidential_mba
    watermark_enabled = db.Column(db.Boolean, nullable=False, default=True)
    hmac_signature = db.Column(db.String(128), nullable=False, default='')
    duration_minutes = db.Column(db.Integer, nullable=False, default=90)
    published_at = db.Column(db.DateTime, default=utc_now, nullable=False)

    course = db.relationship('BusinessCourse', backref=db.backref('lectures', cascade='all, delete-orphan'))
    author = db.relationship('User', foreign_keys=[author_id], backref='authored_lectures')

    @property
    def protected_content(self):
        return decrypt_data(self._protected_content)

    @protected_content.setter
    def protected_content(self, value):
        self._protected_content = encrypt_data(value) or ''

    def _signature_payload(self) -> str:
        return '|'.join([
            str(self.course_id),
            str(self.module_number),
            self.title or '',
            self.material_classification or '',
            self.protected_content or '',
        ])

    def sign(self):
        self.hmac_signature = compute_hmac(self._signature_payload())

    def verify_integrity(self) -> bool:
        return verify_hmac(self._signature_payload(), self.hmac_signature)


class Enrollment(db.Model):
    """Зачисление студента MBA на программу бизнес-школы."""

    __tablename__ = 'enrollments'
    __table_args__ = (
        db.UniqueConstraint('student_id', 'course_id', name='uq_enrollment_student_course'),
    )

    id = db.Column(db.Integer, primary_key=True)
    student_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True)
    course_id = db.Column(db.Integer, db.ForeignKey('business_courses.id', ondelete='CASCADE'), nullable=False, index=True)
    status = db.Column(db.String(20), nullable=False, default='active')  # active / completed / suspended
    progress_pct = db.Column(db.Integer, nullable=False, default=0)
    enrolled_at = db.Column(db.DateTime, default=utc_now, nullable=False)

    student = db.relationship('User', foreign_keys=[student_id], backref=db.backref('enrollments', cascade='all, delete-orphan'))
    course = db.relationship('BusinessCourse', backref=db.backref('enrollments', cascade='all, delete-orphan'))


class BusinessCase(db.Model):
    """Практический бизнес-кейс с зашифрованным заданием."""

    __tablename__ = 'business_cases'

    id = db.Column(db.Integer, primary_key=True)
    course_id = db.Column(db.Integer, db.ForeignKey('business_courses.id', ondelete='CASCADE'), nullable=False, index=True)
    author_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    case_code = db.Column(db.String(32), unique=True, nullable=False, index=True)
    title = db.Column(db.String(200), nullable=False)
    industry = db.Column(db.String(80), nullable=False)
    difficulty = db.Column(db.String(24), nullable=False, default='intermediate')  # basic / intermediate / executive
    _case_brief = db.Column('case_brief_enc', db.Text, nullable=False)
    deadline_date = db.Column(db.Date, nullable=False)
    max_score = db.Column(db.Integer, nullable=False, default=100)
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)

    course = db.relationship('BusinessCourse', backref=db.backref('cases', cascade='all, delete-orphan'))
    author = db.relationship('User', foreign_keys=[author_id], backref='authored_cases')

    @property
    def case_brief(self):
        return decrypt_data(self._case_brief)

    @case_brief.setter
    def case_brief(self, value):
        self._case_brief = encrypt_data(value) or ''


class CaseSubmission(db.Model):
    """Решение бизнес-кейса слушателем (шифрование Fernet + контроль целостности HMAC-SHA256)."""

    __tablename__ = 'case_submissions'

    id = db.Column(db.Integer, primary_key=True)
    case_id = db.Column(db.Integer, db.ForeignKey('business_cases.id', ondelete='CASCADE'), nullable=False, index=True)
    student_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True)
    reviewer_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    _solution_text = db.Column('solution_text_enc', db.Text, nullable=False)
    status = db.Column(db.String(20), nullable=False, default='submitted')  # submitted / reviewed / revision
    score = db.Column(db.Integer, nullable=True)
    instructor_feedback = db.Column(db.Text, nullable=True)
    hmac_signature = db.Column(db.String(128), nullable=False, default='')
    submitted_at = db.Column(db.DateTime, default=utc_now, nullable=False, index=True)
    reviewed_at = db.Column(db.DateTime, nullable=True)

    business_case = db.relationship('BusinessCase', backref=db.backref('submissions', cascade='all, delete-orphan'))
    student = db.relationship('User', foreign_keys=[student_id], backref=db.backref('case_submissions', cascade='all, delete-orphan'))
    reviewer = db.relationship('User', foreign_keys=[reviewer_id])

    @property
    def solution_text(self):
        return decrypt_data(self._solution_text)

    @solution_text.setter
    def solution_text(self, value):
        self._solution_text = encrypt_data(value) or ''

    def _signature_payload(self) -> str:
        return '|'.join([
            str(self.case_id),
            str(self.student_id),
            self.status or '',
            str(self.score if self.score is not None else ''),
            self.solution_text or '',
        ])

    def sign(self):
        self.hmac_signature = compute_hmac(self._signature_payload())

    def verify_integrity(self) -> bool:
        return verify_hmac(self._signature_payload(), self.hmac_signature)


class LectureAccessLog(db.Model):
    """Журнал обращений к защищенным материалам (нагрузочная таблица: 5250+ записей 2026 года)."""

    __tablename__ = 'lecture_access_logs'

    id = db.Column(db.Integer, primary_key=True)
    student_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True)
    lecture_id = db.Column(db.Integer, db.ForeignKey('lectures.id', ondelete='CASCADE'), nullable=False, index=True)
    course_id = db.Column(db.Integer, db.ForeignKey('business_courses.id', ondelete='CASCADE'), nullable=False, index=True)
    jwt_jti = db.Column(db.String(64), nullable=True, index=True)
    watermark_token = db.Column(db.String(48), nullable=False)
    access_type = db.Column(
        db.String(25), nullable=False, index=True
    )  # stream_view / case_view / download_blocked / copy_blocked / token_rejected
    client_ip = db.Column(db.String(64), nullable=False, default='127.0.0.1')
    duration_sec = db.Column(db.Integer, nullable=False, default=0)
    accessed_at = db.Column(db.DateTime, default=utc_now, nullable=False, index=True)

    student = db.relationship('User', foreign_keys=[student_id])
    lecture = db.relationship('Lecture', foreign_keys=[lecture_id])
    course = db.relationship('BusinessCourse', foreign_keys=[course_id])


class UserSession(db.Model):
    """Серверные сессии авторизации с привязкой к JWT jti (5 мин / 15 мин для owner)."""

    __tablename__ = 'user_sessions'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True)
    token = db.Column(db.String(128), unique=True, nullable=False, index=True)
    jwt_jti = db.Column(db.String(64), unique=True, nullable=False, index=True)
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)
    expires_at = db.Column(db.DateTime, nullable=False, index=True)
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    ip_address = db.Column(db.String(64))
    user_agent = db.Column(db.String(256))

    user = db.relationship('User', backref=db.backref('sessions', cascade='all, delete-orphan', lazy='dynamic'))

    def is_expired(self) -> bool:
        return utc_now() > self.expires_at

    def remaining_seconds(self) -> int:
        rem = (self.expires_at - utc_now()).total_seconds()
        return max(0, int(rem))

    @property
    def masked_token(self) -> str:
        if not self.token or len(self.token) < 16:
            return '***'
        return f'{self.token[:10]}...{self.token[-6:]}'


class AuditLog(db.Model):
    """Неизменяемый журнал аудита ИБ с цепочкой хешей SHA-256 (Hash Chaining)."""

    __tablename__ = 'audit_logs'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='SET NULL'), nullable=True, index=True)
    username_snapshot = db.Column(db.String(80), nullable=False, default='guest')
    action = db.Column(db.String(60), nullable=False, index=True)
    details = db.Column(db.Text, nullable=False, default='')
    status = db.Column(db.String(16), nullable=False, default='INFO')  # INFO / WARNING / ALERT
    ip_address = db.Column(db.String(64), default='127.0.0.1')
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False, index=True)
    prev_hash = db.Column(db.String(64), nullable=False)
    curr_hash = db.Column(db.String(64), nullable=False, index=True)

    user = db.relationship('User', foreign_keys=[user_id])

    @staticmethod
    def _calc_hash(
        prev_hash: str,
        created_at: datetime,
        username: str,
        action: str,
        status: str,
        ip: str,
        details: str,
    ) -> str:
        payload = json.dumps(
            {
                'prev_hash': prev_hash,
                'created_at': created_at.isoformat(timespec='microseconds'),
                'username': username,
                'action': action,
                'status': status,
                'ip': ip,
                'details': details,
            },
            sort_keys=True,
            ensure_ascii=False,
        )
        return hashlib.sha256(payload.encode('utf-8')).hexdigest()

    @classmethod
    def log_event(
        cls,
        action: str,
        details: str = '',
        status: str = 'INFO',
        user=None,
        ip_address: str | None = None,
        created_at: datetime | None = None,
        commit: bool = True,
    ):
        last = cls.query.order_by(cls.id.desc()).first()
        prev_hash = last.curr_hash if last else '0' * 64
        ts = created_at or utc_now()
        username = getattr(user, 'username', None) or 'guest'
        uid = getattr(user, 'id', None)
        ip = (ip_address or '127.0.0.1')[:64]
        curr_hash = cls._calc_hash(prev_hash, ts, username, action, status, ip, details)
        entry = cls(
            user_id=uid,
            username_snapshot=username,
            action=action,
            details=details,
            status=status,
            ip_address=ip,
            created_at=ts,
            prev_hash=prev_hash,
            curr_hash=curr_hash,
        )
        db.session.add(entry)
        if commit:
            db.session.commit()
        return entry

    @classmethod
    def verify_chain(cls) -> tuple[bool, int, str]:
        entries = cls.query.order_by(cls.id.asc()).all()
        expected_prev = '0' * 64
        for entry in entries:
            if entry.prev_hash != expected_prev:
                return False, entry.id, f'Нарушена связь prev_hash в записи #{entry.id}'
            recomputed = cls._calc_hash(
                entry.prev_hash,
                entry.created_at,
                entry.username_snapshot,
                entry.action,
                entry.status,
                entry.ip_address or '127.0.0.1',
                entry.details or '',
            )
            if entry.curr_hash != recomputed:
                return False, entry.id, f'Обнаружена модификация данных в записи #{entry.id}'
            expected_prev = entry.curr_hash
        return True, len(entries), f'Проверено записей: {len(entries)}. Целостность цепочки SHA-256 подтверждена.'
