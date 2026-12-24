import re
from flask_wtf import FlaskForm
from wtforms import (
    StringField,
    PasswordField,
    SubmitField,
    TextAreaField,
    IntegerField,
    SelectField,
)
from wtforms.validators import (
    DataRequired,
    Email,
    Length,
    NumberRange,
    Optional,
    EqualTo,
    ValidationError,
)

RESERVED_USERNAMES = {
    'admin',
    'administrator',
    'owner',
    'root',
    'superuser',
    'moderator',
    'system',
    'support',
    'lecturer',
    'director',
    'guest',
    'security',
    'bizschool',
    'bizschoolpro',
}


def validate_strong_password(form, field):
    """Проверка сложности пароля: >=8 символов, заглавная, строчная, цифра и спецсимвол."""
    pwd = field.data or ''
    if len(pwd) < 8:
        raise ValidationError('Пароль должен содержать не менее 8 символов.')
    if not re.search(r'[A-ZА-ЯЁ]', pwd):
        raise ValidationError('Пароль должен содержать хотя бы одну заглавную букву.')
    if not re.search(r'[a-zа-яё]', pwd):
        raise ValidationError('Пароль должен содержать хотя бы одну строчную букву.')
    if not re.search(r'\d', pwd):
        raise ValidationError('Пароль должен содержать хотя бы одну цифру.')
    if not re.search(r'[!@#$%^&*()_+\-=\[\]{};\':"\\|,.<>/?~`]', pwd):
        raise ValidationError('Пароль должен содержать хотя бы один спецсимвол (например: ! @ # $ % *).')
    if ' ' in pwd:
        raise ValidationError('Пароль не должен содержать пробелы.')


def _validate_full_name_value(val: str):
    cleaned = (val or '').strip()
    if re.search(r'\d', cleaned):
        raise ValidationError('ФИО не может содержать цифры.')
    if not re.match(r'^[А-Яа-яЁёA-Za-z-]+(?:\s+[А-Яа-яЁёA-Za-z-]+){1,2}$', cleaned):
        raise ValidationError('Укажите ФИО в формате 2–3 слов (кириллица или латиница, без цифр и спецсимволов).')


def _normalize_phone_value(raw: str) -> str:
    val = re.sub(r'[\s\-\(\)]', '', raw or '')
    if re.match(r'^(\+7|8)\d{10}$', val):
        return '+7' + val[-10:]
    if re.match(r'^\d{10}$', val):
        return '+7' + val
    raise ValidationError('Телефон должен быть в формате +7XXXXXXXXXX, 8XXXXXXXXXX или содержать 10 цифр.')


class RegisterForm(FlaskForm):
    """Форма регистрации слушателя бизнес-школы со строгой валидацией всех полей."""

    username = StringField(
        'Логин',
        validators=[
            DataRequired(message='Введите логин.'),
            Length(min=4, max=32, message='Логин должен быть длиной от 4 до 32 символов.'),
        ],
    )
    email = StringField(
        'Электронная почта (Email)',
        validators=[
            DataRequired(message='Введите email.'),
            Email(message='Введите корректный адрес электронной почты.'),
            Length(max=120, message='Email не должен превышать 120 символов.'),
        ],
    )
    full_name = StringField(
        'ФИО слушателя',
        validators=[
            DataRequired(message='Введите фамилию и имя.'),
            Length(min=5, max=120, message='ФИО должно содержать от 5 до 120 символов.'),
        ],
    )
    phone = StringField(
        'Контактный телефон',
        validators=[DataRequired(message='Введите номер телефона.')],
    )
    company_name = StringField(
        'Компания / должность (необязательно)',
        validators=[Optional(), Length(max=150, message='Название компании не должно превышать 150 символов.')],
    )
    password = PasswordField(
        'Пароль',
        validators=[
            DataRequired(message='Введите пароль.'),
            Length(min=8, max=64, message='Пароль должен быть от 8 до 64 символов.'),
            validate_strong_password,
        ],
    )
    confirm_password = PasswordField(
        'Подтверждение пароля',
        validators=[
            DataRequired(message='Повторите пароль.'),
            EqualTo('password', message='Пароли не совпадают.'),
        ],
    )
    submit = SubmitField('Зарегистрироваться')

    def validate_username(self, field):
        val = (field.data or '').strip()
        if val.isdigit():
            raise ValidationError('Логин не может состоять только из цифр.')
        if not re.match(r'^[A-Za-z][A-Za-z0-9_]{3,31}$', val):
            raise ValidationError(
                'Логин должен начинаться с латинской буквы и содержать только латиницу, цифры и знак «_».'
            )
        if val.lower() in RESERVED_USERNAMES:
            raise ValidationError('Этот логин зарезервирован системой. Выберите другой.')
        field.data = val

    def validate_email(self, field):
        val = (field.data or '').strip()
        if ' ' in val:
            raise ValidationError('Email не должен содержать пробелы.')
        field.data = val.lower()

    def validate_full_name(self, field):
        _validate_full_name_value(field.data)
        field.data = ' '.join((field.data or '').strip().split())

    def validate_phone(self, field):
        field.data = _normalize_phone_value(field.data)

    def validate_password(self, field):
        pwd = (field.data or '').lower()
        username = (self.username.data or '').strip().lower()
        email_local = (self.email.data or '').strip().lower().split('@')[0]
        if username and len(username) >= 4 and username in pwd:
            raise ValidationError('Пароль не должен содержать ваш логин.')
        if email_local and len(email_local) >= 4 and email_local in pwd:
            raise ValidationError('Пароль не должен совпадать с частью email.')


class LoginForm(FlaskForm):
    """Форма входа в систему по логину или email."""

    login_id = StringField(
        'Логин или Email',
        validators=[DataRequired(message='Введите логин или email.'), Length(max=120)],
    )
    password = PasswordField(
        'Пароль',
        validators=[DataRequired(message='Введите пароль.'), Length(max=128)],
    )
    submit = SubmitField('Войти в систему')


class CaseSubmissionForm(FlaskForm):
    """Форма отправки решения практического бизнес-кейса."""

    solution_text = TextAreaField(
        'Аналитическое решение кейса (шифруется Fernet и подписывается HMAC-SHA256)',
        validators=[
            DataRequired(message='Введите текст решения бизнес-кейса.'),
            Length(min=10, max=8000, message='Решение должно содержать от 10 до 8000 символов.'),
        ],
    )
    submit = SubmitField('Отправить решение на проверку')


class CaseReviewForm(FlaskForm):
    """Форма оценивания и рецензирования решения бизнес-кейса преподавателем."""

    score = IntegerField(
        'Оценка (баллы)',
        validators=[
            DataRequired(message='Укажите оценку.'),
            NumberRange(min=0, max=100, message='Допустимый диапазон оценки: 0–100 баллов.'),
        ],
    )
    status = SelectField(
        'Статус проверки',
        choices=[
            ('reviewed', 'Проверено'),
            ('revision', 'Отправлено на доработку'),
        ],
        validators=[DataRequired(message='Выберите статус проверки.')],
    )
    instructor_feedback = TextAreaField(
        'Комментарий преподавателя',
        validators=[
            DataRequired(message='Добавьте отзыв для слушателя.'),
            Length(min=3, max=2000, message='Отзыв должен содержать от 3 до 2000 символов.'),
        ],
    )
    submit = SubmitField('Сохранить оценку и переподписать (HMAC-SHA256)')


class ProfileUpdateForm(FlaskForm):
    """Форма обновления контактных данных слушателя в профиле."""

    full_name = StringField(
        'ФИО',
        validators=[DataRequired(message='Введите ФИО.'), Length(min=5, max=120)],
    )
    phone = StringField(
        'Телефон (шифруется Fernet)',
        validators=[DataRequired(message='Введите номер телефона.')],
    )
    company_name = StringField(
        'Компания / организация',
        validators=[Optional(), Length(max=150)],
    )
    submit = SubmitField('Сохранить профиль')

    def validate_full_name(self, field):
        _validate_full_name_value(field.data)
        field.data = ' '.join((field.data or '').strip().split())

    def validate_phone(self, field):
        field.data = _normalize_phone_value(field.data)


class ChangePasswordForm(FlaskForm):
    """Форма смены собственного пароля авторизованным пользователем."""

    current_password = PasswordField(
        'Текущий пароль',
        validators=[DataRequired(message='Введите текущий пароль.')],
    )
    new_password = PasswordField(
        'Новый пароль',
        validators=[
            DataRequired(message='Введите новый пароль.'),
            Length(min=8, max=64, message='Пароль должен быть от 8 до 64 символов.'),
            validate_strong_password,
        ],
    )
    confirm_password = PasswordField(
        'Подтверждение нового пароля',
        validators=[
            DataRequired(message='Повторите новый пароль.'),
            EqualTo('new_password', message='Пароли должны совпадать.'),
        ],
    )
    submit = SubmitField('Сменить пароль')


class AdminPasswordResetForm(FlaskForm):
    """Форма принудительного сброса пароля администратором ИБ или директором."""

    new_password = PasswordField(
        'Новый пароль',
        validators=[
            DataRequired(message='Введите новый пароль.'),
            Length(min=8, max=64, message='Пароль должен быть от 8 до 64 символов.'),
            validate_strong_password,
        ],
    )
    submit = SubmitField('Сбросить пароль')
