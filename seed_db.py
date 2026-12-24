import random
import secrets
import sys
from datetime import date, datetime, timedelta
from decimal import Decimal

from faker import Faker
from flask import Flask
from sqlalchemy import text

from config import Config
from encryption import generate_watermark_token
from extensions import db
from models import (
    AuditLog,
    BusinessCase,
    BusinessCourse,
    CaseSubmission,
    Enrollment,
    Lecture,
    LectureAccessLog,
    User,
)

fake = Faker('ru_RU')
Faker.seed(202604)
rng = random.Random(202604)

COMPANIES = [
    'АО «СеверИнвест Групп»',
    'ПАО «ВолгаТрансЛогистик»',
    'ООО «ТехноПром Холдинг»',
    'АО «БалтикЭнерго»',
    'ООО «АльфаФинКонсалт»',
    'ПАО «СибирьМеталл»',
    'ООО «ГлобалРитейл Девелопмент»',
    'АО «МедФарм Капитал»',
    'ООО «Цифровая Индустрия»',
    'АО «ЕвразияАгро»',
    'ООО «СтройПлатформа»',
    'АО «НеваБанк Корпоратив»',
]

COURSES_DATA = [
    (
        'MBA-FIN-101',
        'Корпоративные финансы и оценка бизнеса',
        'Финансы',
        72,
        Decimal('245000.00'),
        'standard',
        'Моделирование денежных потоков DCF, расчет WACC, структура капитала и инвестиционная экспертиза проектов 2026 года.',
    ),
    (
        'MBA-STR-102',
        'Стратегический менеджмент и конкурентные преимущества',
        'Стратегия',
        64,
        Decimal('230000.00'),
        'standard',
        'Анализ отраслевой привлекательности, портфельное управление, построение стратегических карт и внедрение OKR.',
    ),
    (
        'EMBA-MA-201',
        'Executive M&A: сделки слияния и поглощения',
        'M&A и капитал',
        84,
        Decimal('490000.00'),
        'executive',
        'Закрытая программа для собственников и топ-менеджмента: Due Diligence, структурирование сделок, антимонопольные риски и PMI.',
    ),
    (
        'EMBA-GOV-202',
        'Корпоративное управление и совет директоров',
        'Управление',
        48,
        Decimal('380000.00'),
        'executive',
        'Архитектура корпоративного контроля, акционерные соглашения, ответственность директоров и система внутреннего аудита.',
    ),
    (
        'MBA-OPS-103',
        'Операционная эффективность и управление цепями поставок',
        'Операции',
        56,
        Decimal('210000.00'),
        'standard',
        'Бережливые процессы, управление запасами, устойчивость цепочек поставок и автоматизация производственного планирования.',
    ),
    (
        'MBA-MKT-104',
        'Цифровой маркетинг и продуктовая стратегия B2B',
        'Маркетинг',
        52,
        Decimal('195000.00'),
        'standard',
        'Юнит-экономика корпоративных продуктов, ценообразование на B2B-рынках, управление воронкой и удержанием ключевых клиентов.',
    ),
    (
        'EMBA-RSK-203',
        'Риск-менеджмент и комплаенс в холдингах',
        'Риск и ИБ',
        60,
        Decimal('420000.00'),
        'executive',
        'Финансовые, операционные и киберриски группы компаний, защита коммерческой тайны, санкционный комплаенс и BCP-планирование.',
    ),
    (
        'MBA-LDR-105',
        'Лидерство, переговоры и организационная трансформация',
        'Лидерство',
        44,
        Decimal('185000.00'),
        'standard',
        'Жесткие деловые переговоры, управление изменениями в распределенных командах и развитие управленческих компетенций.',
    ),
]

LECTURE_TITLES_BY_COURSE = {
    'MBA-FIN-101': [
        'Построение трехкомпонентной финансовой модели (P&L, BS, CF)',
        'Средневзвешенная стоимость капитала WACC и премии за риск в 2026 году',
        'Мультипликативная оценка EV/EBITDA и терминальная стоимость',
        'Оптимизация долговой нагрузки и ковенанты банковского финансирования',
    ],
    'MBA-STR-102': [
        'Диагностика бизнес-модели и цепочки создания ценности',
        'Конкурентное позиционирование и выход в смежные сегменты',
        'Декомпозиция стратегии на годовые цели и систему KPI/OKR',
        'Стратегический контроль и адаптация плана при высокой волатильности',
    ],
    'EMBA-MA-201': [
        'Отбор целевых активов и предварительная инвестиционная записка (Teaser/IM)',
        'Комплексный финансовый, юридический и налоговый Due Diligence',
        'Структурирование цены: locked box, completion accounts и earn-out',
        'Интеграция после закрытия сделки (Post-Merger Integration) за 100 дней',
    ],
    'EMBA-GOV-202': [
        'Матрица полномочий: общее собрание акционеров, совет директоров и правление',
        'Независимые директора и работа профильных комитетов совета',
        'Акционерные соглашения и защита миноритарных пакетов',
        'Раскрытие информации, внутренний контроль и профилактика конфликта интересов',
    ],
    'MBA-OPS-103': [
        'Картирование потока создания ценности и устранение узких мест',
        'Стратегии закупок, диверсификация поставщиков и управление SLA',
        'Модели прогнозирования спроса и балансировка оборотного капитала',
        'Внедрение систем мониторинга операционной эффективности в цехах и складах',
    ],
    'MBA-MKT-104': [
        'Сегментация корпоративных заказчиков и расчет потенциала рынка TAM/SAM/SOM',
        'Юнит-экономика подписной и проектной моделей: LTV, CAC и срок окупаемости',
        'Архитектура продуктового портфеля и ценностное ценообразование B2B',
        'Управление ключевыми аккаунтами (KAM) и программы долгосрочной лояльности',
    ],
    'EMBA-RSK-203': [
        'Реестр стратегических рисков холдинга и методика оценки ущерба VaR',
        'Режим коммерческой тайны и защита конфиденциальных управленческих данных',
        'Комплаенс-контроль контрагентов и проверка бенефициарных владельцев',
        'План непрерывности бизнеса (BCP) и антикризисные коммуникации',
    ],
    'MBA-LDR-105': [
        'Подготовка к многосторонним переговорам и определение BATNA/ZOPA',
        'Управление сопротивлением изменениям при цифровой трансформации',
        'Обратная связь, делегирование и развитие преемников уровня C-1',
        'Эффективная фасилитация стратегических сессий совета руководителей',
    ],
}

CASES_BY_COURSE = {
    'MBA-FIN-101': [
        ('Оценка расширения производственного комплекса в Поволжье', 'Промышленность', 'intermediate'),
        ('Рефинансирование облигационного займа на сумму 4,5 млрд руб.', 'Финансы', 'executive'),
        ('Выбор между лизингом и прямым приобретением парка техники', 'Логистика', 'basic'),
    ],
    'MBA-STR-102': [
        ('Выход регионального дистрибьютора на федеральный B2B-рынок', 'Дистрибуция', 'intermediate'),
        ('Диверсификация портфеля IT-интегратора в сторону SaaS-продуктов', 'Технологии', 'intermediate'),
        ('Защита доли рынка при входе крупного федерального игрока', 'Ритейл', 'basic'),
    ],
    'EMBA-MA-201': [
        ('Поглощение конкурирующего логистического оператора (EV 8,2 млрд руб.)', 'Транспорт и логистика', 'executive'),
        ('Разрешение спора по корректировке оборотного капитала (Closing Accounts)', 'Машиностроение', 'executive'),
        ('Интеграция ERP и коммерческих команд двух объединяемых холдингов', 'Энергетика', 'executive'),
    ],
    'EMBA-GOV-202': [
        ('Разрешение тупиковой ситуации (deadlock) между двумя акционерами 50/50', 'Недвижимость', 'executive'),
        ('Формирование комитета по аудиту и рискам при подготовке к облигациям', 'Фармацевтика', 'intermediate'),
        ('Проверка сделки с заинтересованностью на уровне совета директоров', 'Металлургия', 'executive'),
    ],
    'MBA-OPS-103': [
        ('Снижение уровня неликвидных запасов в распределительном центре на 25%', 'Ритейл', 'intermediate'),
        ('Перестройка маршрутной сети после смены ключевых поставщиков сырья', 'Агробизнес', 'intermediate'),
        ('Повышение коэффициента загрузки оборудования (OEE) на двух линиях', 'Производство', 'basic'),
    ],
    'MBA-MKT-104': [
        ('Перевод корпоративных клиентов на гибридную модель подписки', 'B2B-сервисы', 'intermediate'),
        ('Оптимизация стоимости привлечения клиента в длинном цикле продаж', 'Программное обеспечение', 'basic'),
        ('Запуск новой линейки промышленного оборудования в премиум-сегменте', 'Инжиниринг', 'intermediate'),
    ],
    'EMBA-RSK-203': [
        ('Расследование утечки прайс-листов и финансовых моделей в дочернем обществе', 'Информационная безопасность', 'executive'),
        ('Стресс-тестирование ликвидности группы при росте ключевой ставки на 300 б.п.', 'Финансы', 'executive'),
        ('Построение плана восстановления критических процессов после сбоя ЦОД', 'Телекоммуникации', 'intermediate'),
    ],
    'MBA-LDR-105': [
        ('Переговоры о продлении стратегического контракта на новых ценовых условиях', 'Поставки и сервис', 'intermediate'),
        ('Объединение двух региональных дирекций без потери ключевых экспертов', 'Управление персоналом', 'intermediate'),
        ('Антикризисная коммуникация с коллективом при реорганизации филиальной сети', 'Банковский сектор', 'basic'),
    ],
}

SOLUTION_TEMPLATES = [
    'Проведен расчет ключевых финансовых показателей по базовому, оптимистичному и консервативному сценариям 2026 года. '
    'Рекомендуется поэтапная реализация с контрольными точками окупаемости через 9 и 18 месяцев.',
    'Сформирована матрица рисков и перечень компенсирующих мер. В качестве приоритетного варианта предложена '
    'защита маржинальности за счет пересмотра условий контрактов и централизации закупочных процедур.',
    'Подготовлена дорожная карта трансформации на 12 месяцев с распределением ответственности между дирекциями, '
    'ключевыми индикаторами исполнения и бюджетом операционных расходов.',
    'Выполнен сравнительный анализ трех альтернативных стратегий. Оптимальный вариант обеспечивает рост EBITDA на 4,2 п.п. '
    'при сохранении показателя Чистый долг/EBITDA в пределах установленных банковских ковенантов.',
]

FEEDBACK_TEMPLATES = [
    'Сильная финансовая аргументация и аккуратные допущения. Рекомендую дополнительно раскрыть анализ чувствительности.',
    'Логика решения выстроена последовательно, риски оценены реалистично. Зачтено с высокой оценкой.',
    'Хорошая управленческая проработка. Следует уточнить сроки окупаемости и резерв оборотного капитала.',
    'Требуется доработать раздел с антимонопольными ограничениями и обновить расчет NPV при повышенной ставке дисконтирования.',
]

VIEW_ANALYTICS_SQL = """
CREATE OR REPLACE VIEW v_course_analytics_2026 AS
WITH enrollment_stats AS (
    SELECT course_id, COUNT(DISTINCT student_id) AS enrolled_students
    FROM enrollments
    GROUP BY course_id
),
lecture_stats AS (
    SELECT course_id, COUNT(*) AS lectures_count
    FROM lectures
    GROUP BY course_id
),
access_stats AS (
    SELECT
        course_id,
        COUNT(*) AS total_access_events_2026,
        COUNT(*) FILTER (WHERE access_type = 'stream_view') AS stream_views,
        COUNT(*) FILTER (WHERE access_type = 'case_view') AS case_views,
        COUNT(*) FILTER (WHERE access_type IN ('download_blocked', 'copy_blocked', 'token_rejected')) AS security_blocks,
        COALESCE(ROUND(AVG(NULLIF(duration_sec, 0)) / 60.0, 1), 0) AS avg_view_minutes
    FROM lecture_access_logs
    WHERE accessed_at >= TIMESTAMP '2026-01-01 00:00:00'
      AND accessed_at < TIMESTAMP '2027-01-01 00:00:00'
    GROUP BY course_id
)
SELECT
    c.id AS course_id,
    c.code AS course_code,
    c.title AS course_title,
    c.category,
    c.access_tier,
    u.full_name AS instructor_name,
    COALESCE(es.enrolled_students, 0) AS enrolled_students,
    COALESCE(ls.lectures_count, 0) AS lectures_count,
    COALESCE(ac.total_access_events_2026, 0) AS total_access_events_2026,
    COALESCE(ac.stream_views, 0) AS stream_views,
    COALESCE(ac.case_views, 0) AS case_views,
    COALESCE(ac.security_blocks, 0) AS security_blocks,
    COALESCE(ac.avg_view_minutes, 0) AS avg_view_minutes
FROM business_courses c
JOIN users u ON u.id = c.instructor_id
LEFT JOIN enrollment_stats es ON es.course_id = c.id
LEFT JOIN lecture_stats ls ON ls.course_id = c.id
LEFT JOIN access_stats ac ON ac.course_id = c.id
ORDER BY total_access_events_2026 DESC, c.id ASC;
"""


def create_seed_app() -> Flask:
    app = Flask(__name__)
    app.config.from_object(Config)
    db.init_app(app)
    return app


def make_full_name(is_male: bool) -> str:
    if is_male:
        return f'{fake.last_name_male()} {fake.first_name_male()} {fake.middle_name_male()}'
    return f'{fake.last_name_female()} {fake.first_name_female()} {fake.middle_name_female()}'


def make_phone() -> str:
    code = rng.choice(['903', '905', '910', '915', '916', '925', '926', '929', '962', '985', '999'])
    return f'+7({code}){rng.randint(100, 999)}-{rng.randint(10, 99)}-{rng.randint(10, 99)}'


def random_dt_2026(start_date: date = date(2026, 1, 1), end_date: date = date(2026, 12, 24)) -> datetime:
    days_span = (end_date - start_date).days
    d = start_date + timedelta(days=rng.randint(0, max(0, days_span)))
    hour = rng.randint(8, 21)
    minute = rng.randint(0, 59)
    second = rng.randint(0, 59)
    return datetime(d.year, d.month, d.day, hour, minute, second)


def make_unique_email(used_emails: set[str]) -> str:
    for _ in range(100):
        candidate = fake.unique.email().lower()
        if candidate not in used_emails:
            used_emails.add(candidate)
            return candidate
    idx = len(used_emails) + 1
    candidate = f'member{idx}@bizschool.ru'
    used_emails.add(candidate)
    return candidate


def seed(reset: bool = False):
    app = create_seed_app()
    with app.app_context():
        if reset:
            db.session.execute(text('DROP VIEW IF EXISTS v_course_analytics_2026'))
            db.session.commit()
            db.drop_all()
            db.create_all()
        else:
            db.create_all()
            if User.query.count() > 0:
                db.session.execute(text(VIEW_ANALYTICS_SQL))
                db.session.commit()
                course3 = BusinessCourse.query.order_by(BusinessCourse.id.asc()).offset(2).first()
                closed_lecture = (
                    Lecture.query.filter_by(course_id=course3.id).order_by(Lecture.module_number.asc(), Lecture.id.asc()).first()
                    if course3
                    else None
                )
                closed_case = (
                    BusinessCase.query.filter_by(course_id=course3.id).order_by(BusinessCase.id.asc()).first()
                    if course3
                    else None
                )
                print('[INFO] База данных уже заполнена (повторный запуск без --reset пропущен).')
                print(f'closed_lecture_id={closed_lecture.id if closed_lecture else None}')
                print(f'closed_case_id={closed_case.id if closed_case else None}')
                return

        used_emails = {
            'owner@bizschool.ru',
            'admin@bizschool.ru',
            'lecturer1@bizschool.ru',
            'student1@bizschool.ru',
        }

        # 1. Демо-аккаунты (4 шт.)
        owner = User(
            username='owner_bs',
            email='owner@bizschool.ru',
            full_name='Громов Виктор Александрович',
            role='owner',
            company_name='Бизнес-школа BizSchoolPro',
            student_code='BS-2026-0001',
            created_at=datetime(2026, 1, 2, 9, 15, 0),
        )
        owner.phone = '+7(916)540-12-01'
        owner.set_password('Owner#2026!')

        admin = User(
            username='admin_bs',
            email='admin@bizschool.ru',
            full_name='Соколова Марина Игоревна',
            role='admin',
            company_name='Бизнес-школа BizSchoolPro',
            student_code='BS-2026-0002',
            created_at=datetime(2026, 1, 2, 9, 30, 0),
        )
        admin.phone = '+7(926)718-44-02'
        admin.set_password('Admin#2026!')

        lecturer_volkov = User(
            username='lecturer_volkov',
            email='lecturer1@bizschool.ru',
            full_name='Волков Андрей Николаевич',
            role='worker',
            company_name='Бизнес-школа BizSchoolPro',
            student_code='BS-2026-0003',
            created_at=datetime(2026, 1, 3, 10, 0, 0),
        )
        lecturer_volkov.phone = '+7(903)412-88-03'
        lecturer_volkov.set_password('Lecturer#2026!')

        student_petrov = User(
            username='student_petrov',
            email='student1@bizschool.ru',
            full_name='Петров Дмитрий Олегович',
            role='client',
            company_name='АО «СеверИнвест Групп»',
            student_code='BS-2026-0004',
            created_at=datetime(2026, 1, 5, 11, 20, 0),
        )
        student_petrov.phone = '+7(999)801-35-04'
        student_petrov.set_password('Student#2026!')

        db.session.add_all([owner, admin, lecturer_volkov, student_petrov])
        db.session.flush()

        # 2. Дополнительные 5 преподавателей (worker) и 95 студентов (client)
        extra_lecturers: list[User] = []
        extra_students: list[User] = []

        for i in range(1, 6):
            is_male = rng.choice([True, False])
            u = User(
                username=f'lecturer_{i + 1:02d}',
                email=make_unique_email(used_emails),
                full_name=make_full_name(is_male),
                role='worker',
                company_name='Бизнес-школа BizSchoolPro',
                student_code=f'BS-2026-{4 + i:04d}',
                created_at=random_dt_2026(date(2026, 1, 3), date(2026, 1, 25)),
            )
            u.phone = make_phone()
            u.set_password(f'LectPass#{2026 + i}!')
            extra_lecturers.append(u)

        for i in range(1, 96):
            is_male = rng.choice([True, False])
            u = User(
                username=f'student_{i + 1:03d}',
                email=make_unique_email(used_emails),
                full_name=make_full_name(is_male),
                role='client',
                company_name=rng.choice(COMPANIES),
                student_code=f'BS-2026-{9 + i:04d}',
                created_at=random_dt_2026(date(2026, 1, 6), date(2026, 9, 15)),
            )
            u.phone = make_phone()
            u.set_password(f'StudMBA#{2026}!{i:02d}')
            extra_students.append(u)

        db.session.add_all(extra_lecturers + extra_students)
        db.session.flush()

        all_lecturers = [lecturer_volkov] + extra_lecturers
        all_students = [student_petrov] + extra_students

        # 3. 8 бизнес-курсов
        courses: list[BusinessCourse] = []
        for idx, (code, title, category, hours, fee, tier, desc) in enumerate(COURSES_DATA):
            if idx < 2:
                instructor = lecturer_volkov
            else:
                instructor = extra_lecturers[(idx - 2) % len(extra_lecturers)]
            c = BusinessCourse(
                code=code,
                title=title,
                category=category,
                instructor_id=instructor.id,
                duration_hours=hours,
                tuition_fee=fee,
                access_tier=tier,
                description=desc,
                is_active=True,
                created_at=datetime(2026, 1, 4, 10 + idx % 8, 0, 0),
            )
            courses.append(c)

        db.session.add_all(courses)
        db.session.flush()

        # 4. 32 лекции (по 4 на курс) с Fernet-шифрованием и HMAC-SHA256
        lectures_by_course: dict[int, list[Lecture]] = {}
        all_lectures: list[Lecture] = []

        for course in courses:
            titles = LECTURE_TITLES_BY_COURSE[course.code]
            lectures_by_course[course.id] = []
            for mod_num, lec_title in enumerate(titles, start=1):
                classification = 'confidential_mba' if course.access_tier == 'executive' else 'commercial'
                body = (
                    f'Коммерческий учебный модуль №{mod_num} программы «{course.title}» ({course.code}).\n'
                    f'Тема: {lec_title}.\n\n'
                    f'1. Ключевые положения и методология 2026 года.\n'
                    f'Разбираются практические подходы к принятию управленческих решений на примере российских '
                    f'и международных холдингов с учетом актуальной стоимости капитала и ограничений рынка.\n\n'
                    f'2. Аналитический инструментарий.\n'
                    f'Включает контрольные показатели эффективности, сценарии стресс-тестирования, '
                    f'матрицу полномочий руководителей и шаблоны управленческой отчетности.\n\n'
                    f'3. Правовой режим доступа.\n'
                    f'Материал относится к категории «{"Конфиденциально MBA" if classification == "confidential_mba" else "Коммерческий доступ"}». '
                    f'Передача третьим лицам и копирование без согласия BizSchoolPro запрещены; при отображении наносится персональный водяной знак.'
                )
                lec = Lecture(
                    course_id=course.id,
                    author_id=course.instructor_id,
                    module_number=mod_num,
                    title=lec_title,
                    summary=f'Модуль {mod_num}: методические материалы, формулы и практические ориентиры по теме «{lec_title}».',
                    material_classification=classification,
                    watermark_enabled=True,
                    duration_minutes=rng.choice([75, 90, 105, 120]),
                    published_at=datetime(2026, 1, 10, 10, 0, 0) + timedelta(days=mod_num * 5),
                )
                lec.protected_content = body
                lec.sign()
                lectures_by_course[course.id].append(lec)
                all_lectures.append(lec)

        db.session.add_all(all_lectures)
        db.session.flush()

        # 5. Зачисления (Enrollments)
        # ВАЖНО: student_petrov зачислен ТОЛЬКО на курсы #1 и #2 (для Anti-IDOR проверки курса #3 и #4–#8)
        enrollments: list[Enrollment] = [
            Enrollment(
                student_id=student_petrov.id,
                course_id=courses[0].id,
                status='active',
                progress_pct=68,
                enrolled_at=datetime(2026, 1, 12, 11, 0, 0),
            ),
            Enrollment(
                student_id=student_petrov.id,
                course_id=courses[1].id,
                status='active',
                progress_pct=42,
                enrolled_at=datetime(2026, 2, 3, 14, 20, 0),
            ),
        ]
        student_courses_map: dict[int, list[BusinessCourse]] = {
            student_petrov.id: [courses[0], courses[1]],
        }

        for student in extra_students:
            k = rng.randint(2, 4)
            chosen = rng.sample(courses, k=k)
            student_courses_map[student.id] = chosen
            for c in chosen:
                status = rng.choices(['active', 'completed', 'suspended'], weights=[75, 20, 5], k=1)[0]
                progress = 100 if status == 'completed' else rng.randint(10, 95)
                enrollments.append(
                    Enrollment(
                        student_id=student.id,
                        course_id=c.id,
                        status=status,
                        progress_pct=progress,
                        enrolled_at=random_dt_2026(date(2026, 1, 10), date(2026, 10, 15)),
                    )
                )

        db.session.add_all(enrollments)
        db.session.flush()

        # 6. 24 бизнес-кейса (по 3 на курс)
        cases_by_course: dict[int, list[BusinessCase]] = {}
        all_cases: list[BusinessCase] = []
        case_seq = 1

        for course in courses:
            cases_by_course[course.id] = []
            for idx, (title, industry, difficulty) in enumerate(CASES_BY_COURSE[course.code], start=1):
                deadline = date(2026, min(12, 3 + idx * 3), rng.choice([15, 20, 25]))
                brief = (
                    f'Описание ситуации ({course.code}, отрасль: {industry}).\n'
                    f'Совет директоров рассматривает задачу: «{title}».\n'
                    f'Исходные данные 2026 года: выручка направления 14,8 млрд руб., рентабельность по EBITDA 19,4%, '
                    f'целевая ставка дисконтирования 21,5% годовых.\n'
                    f'Требуется представить финансово обоснованное решение, оценку ключевых рисков и план внедрения на 12 месяцев.'
                )
                bc = BusinessCase(
                    course_id=course.id,
                    author_id=course.instructor_id,
                    case_code=f'CASE-2026-{case_seq:03d}',
                    title=title,
                    industry=industry,
                    difficulty=difficulty,
                    deadline_date=deadline,
                    max_score=100,
                    created_at=datetime(2026, 1, 15, 12, 0, 0) + timedelta(days=idx * 7),
                )
                bc.case_brief = brief
                cases_by_course[course.id].append(bc)
                all_cases.append(bc)
                case_seq += 1

        db.session.add_all(all_cases)
        db.session.flush()

        # 7. ~260 решений бизнес-кейсов (CaseSubmission)
        submissions: list[CaseSubmission] = []

        # Гарантированные решения student_petrov по кейсам курсов #1 и #2
        petrov_cases = [
            (cases_by_course[courses[0].id][0], 'reviewed', 92, courses[0].instructor_id),
            (cases_by_course[courses[0].id][1], 'submitted', None, None),
            (cases_by_course[courses[1].id][0], 'reviewed', 87, courses[1].instructor_id),
        ]
        for bc, status, score, rev_id in petrov_cases:
            sub_dt = random_dt_2026(date(2026, 3, 1), date(2026, 11, 20))
            sub = CaseSubmission(
                case_id=bc.id,
                student_id=student_petrov.id,
                reviewer_id=rev_id,
                status=status,
                score=score,
                instructor_feedback=rng.choice(FEEDBACK_TEMPLATES) if status == 'reviewed' else None,
                submitted_at=sub_dt,
                reviewed_at=sub_dt + timedelta(days=rng.randint(2, 6)) if status == 'reviewed' else None,
            )
            sub.solution_text = rng.choice(SOLUTION_TEMPLATES)
            sub.sign()
            submissions.append(sub)

        # Остальные решения (до 260 всего, включая чужие решения по курсу #3 и остальным курсам)
        enrolled_by_course: dict[int, list[User]] = {c.id: [] for c in courses}
        for s in extra_students:
            for c in student_courses_map[s.id]:
                enrolled_by_course[c.id].append(s)

        target_extra_subs = 257
        created_pairs: set[tuple[int, int]] = {(bc.id, student_petrov.id) for bc, _, _, _ in petrov_cases}

        attempts = 0
        while len(submissions) < target_extra_subs + len(petrov_cases) and attempts < 2000:
            attempts += 1
            course = rng.choice(courses)
            pool = enrolled_by_course[course.id]
            if not pool:
                continue
            student = rng.choice(pool)
            bc = rng.choice(cases_by_course[course.id])
            pair = (bc.id, student.id)
            if pair in created_pairs:
                continue
            created_pairs.add(pair)

            status = rng.choices(['reviewed', 'submitted', 'revision'], weights=[62, 26, 12], k=1)[0]
            sub_dt = random_dt_2026(date(2026, 2, 1), date(2026, 12, 20))
            score = None
            reviewer_id = None
            feedback = None
            reviewed_at = None
            if status == 'reviewed':
                score = rng.randint(68, 99)
                reviewer_id = course.instructor_id
                feedback = rng.choice(FEEDBACK_TEMPLATES)
                reviewed_at = min(datetime(2026, 12, 24, 21, 0, 0), sub_dt + timedelta(days=rng.randint(1, 7)))
            elif status == 'revision':
                score = rng.randint(45, 65)
                reviewer_id = course.instructor_id
                feedback = FEEDBACK_TEMPLATES[3]
                reviewed_at = min(datetime(2026, 12, 24, 21, 0, 0), sub_dt + timedelta(days=rng.randint(1, 5)))

            sub = CaseSubmission(
                case_id=bc.id,
                student_id=student.id,
                reviewer_id=reviewer_id,
                status=status,
                score=score,
                instructor_feedback=feedback,
                submitted_at=sub_dt,
                reviewed_at=reviewed_at,
            )
            sub.solution_text = rng.choice(SOLUTION_TEMPLATES)
            sub.sign()
            submissions.append(sub)

        db.session.add_all(submissions)
        db.session.flush()

        # 8. 5 250 записей в lecture_access_logs (строго 2026 год, 08:00–22:00)
        access_types = ['stream_view', 'case_view', 'download_blocked', 'copy_blocked', 'token_rejected']
        access_weights = [64, 21, 7, 5, 3]
        ip_pool = [f'10.24.{rng.randint(1, 15)}.{rng.randint(10, 240)}' for _ in range(40)] + [
            f'195.133.{rng.randint(10, 90)}.{rng.randint(2, 250)}' for _ in range(25)
        ]

        log_rows = []
        for _ in range(5250):
            student = rng.choice(all_students)
            student_courses = student_courses_map[student.id]
            atype = rng.choices(access_types, weights=access_weights, k=1)[0]
            if atype == 'token_rejected' and rng.random() < 0.35:
                # Часть отклоненных попыток — к курсам вне зачисления
                course = rng.choice(courses)
            else:
                course = rng.choice(student_courses)
            lecture = rng.choice(lectures_by_course[course.id])
            jti = secrets.token_hex(16)
            wm = generate_watermark_token(student.student_code, lecture.id, jti)
            if atype in ('stream_view', 'case_view'):
                duration_sec = rng.randint(180, 4800)
            else:
                duration_sec = rng.randint(0, 35)
            log_rows.append(
                {
                    'student_id': student.id,
                    'lecture_id': lecture.id,
                    'course_id': course.id,
                    'jwt_jti': jti,
                    'watermark_token': wm,
                    'access_type': atype,
                    'client_ip': rng.choice(ip_pool),
                    'duration_sec': duration_sec,
                    'accessed_at': random_dt_2026(date(2026, 1, 1), date(2026, 12, 24)),
                }
            )

        db.session.bulk_insert_mappings(LectureAccessLog, log_rows)
        db.session.flush()

        # 9. ~25 записей в audit_logs с валидной SHA-256 цепочкой
        closed_course = courses[2]
        closed_lecture = lectures_by_course[closed_course.id][0]
        closed_case = cases_by_course[closed_course.id][0]

        audit_events = [
            (datetime(2026, 1, 2, 9, 15, 10), owner, 'SYSTEM_INIT', 'INFO', '127.0.0.1', 'Инициализация защищенной ИС «Бизнес-школа» (BizSchoolPro, 2026).'),
            (datetime(2026, 1, 2, 9, 31, 0), admin, 'DB_KEYS_LOADED', 'INFO', '10.24.0.10', 'Ключи Fernet, HMAC-SHA256 и JWT HS256 успешно загружены из окружения.'),
            (datetime(2026, 1, 3, 10, 5, 22), lecturer_volkov, 'COURSE_CREATED', 'INFO', '10.24.1.15', f'Опубликован курс {courses[0].code} ({courses[0].title}).'),
            (datetime(2026, 1, 3, 11, 40, 11), lecturer_volkov, 'LECTURE_SIGNED', 'INFO', '10.24.1.15', 'Сформированы имитовставки HMAC-SHA256 для учебных модулей курса MBA-FIN-101.'),
            (datetime(2026, 1, 5, 11, 22, 4), student_petrov, 'REGISTER_SUCCESS', 'INFO', '195.133.24.19', 'Зарегистрирован слушатель student_petrov (BS-2026-0004).'),
            (datetime(2026, 1, 12, 11, 1, 35), admin, 'ENROLLMENT_GRANTED', 'INFO', '10.24.0.10', 'Слушатель student_petrov зачислен на программу MBA-FIN-101.'),
            (datetime(2026, 2, 3, 14, 21, 9), admin, 'ENROLLMENT_GRANTED', 'INFO', '10.24.0.10', 'Слушатель student_petrov зачислен на программу MBA-STR-102.'),
            (datetime(2026, 2, 18, 16, 44, 0), student_petrov, 'JWT_ISSUED', 'INFO', '195.133.24.19', 'Выпущен короткоживущий JWT (HS256, TTL=5 мин) для доступа к модулю MBA-FIN-101.'),
            (datetime(2026, 3, 4, 15, 12, 48), student_petrov, 'DOWNLOAD_BLOCKED', 'WARNING', '195.133.24.19', 'Заблокирована попытка прямой выгрузки зашифрованного модуля MBA-STR-102.'),
            (datetime(2026, 3, 19, 10, 30, 15), admin, 'INTEGRITY_CHECK_OK', 'INFO', '10.24.0.10', 'Плановая проверка HMAC-SHA256 всех 32 лекционных модулей: нарушений нет.'),
            (datetime(2026, 4, 7, 13, 55, 41), lecturer_volkov, 'CASE_REVIEWED', 'INFO', '10.24.1.15', 'Проверено решение кейса CASE-2026-001 слушателя student_petrov (оценка 92/100).'),
            (datetime(2026, 4, 22, 18, 9, 12), None, 'LOGIN_FAILED', 'WARNING', '195.133.72.88', 'Неудачная попытка входа в учетную запись admin_bs (неверный пароль).'),
            (datetime(2026, 4, 22, 18, 10, 44), None, 'BRUTEFORCE_LOCK', 'ALERT', '195.133.72.88', 'Сработал лимит 5 неудачных попыток входа: временная блокировка на 5 минут.'),
            (datetime(2026, 5, 14, 12, 4, 33), student_petrov, 'IDOR_BLOCKED', 'ALERT', '195.133.24.19', f'Заблокирован несанкционированный запрос к закрытой лекции #{closed_lecture.id} ({closed_course.code}).'),
            (datetime(2026, 6, 3, 9, 48, 27), owner, 'RBAC_AUDIT', 'INFO', '10.24.0.5', 'Проверено разграничение ролей guest/client/worker/admin/owner.'),
            (datetime(2026, 6, 28, 17, 15, 50), None, 'JWT_REJECTED', 'ALERT', '195.133.54.112', 'Отклонен поддельный JWT с заголовком alg=none.'),
            (datetime(2026, 7, 16, 11, 20, 18), admin, 'SESSION_REVOKED', 'INFO', '10.24.0.10', 'Принудительно отозвана неактивная сессия слушателя student_014.'),
            (datetime(2026, 8, 9, 14, 33, 5), lecturer_volkov, 'LECTURE_ACCESSED', 'INFO', '10.24.1.15', 'Просмотр аналитики вовлеченности и журнала защиты материалов MBA-FIN-101.'),
            (datetime(2026, 9, 1, 10, 0, 2), owner, 'TERM_OPENED', 'INFO', '10.24.0.5', 'Открыт осенний учебный поток 2026 года (8 программ, 96 слушателей).'),
            (datetime(2026, 9, 25, 16, 18, 42), student_petrov, 'COPY_BLOCKED', 'WARNING', '195.133.24.19', 'Сработал перехват буфера обмена на защищенной странице с водяным знаком.'),
            (datetime(2026, 10, 12, 13, 42, 19), admin, 'BACKUP_VERIFIED', 'INFO', '10.24.0.10', 'Проверена резервная копия PostgreSQL bizschool_db и сохранность шифротекстов Fernet.'),
            (datetime(2026, 11, 4, 15, 7, 55), None, 'IDOR_BLOCKED', 'ALERT', '195.133.54.112', f'Попытка чтения закрытого кейса #{closed_case.id} ({closed_course.code}) без зачисления.'),
            (datetime(2026, 11, 29, 19, 22, 11), admin, 'SECURITY_HEADERS_OK', 'INFO', '10.24.0.10', 'Контроль заголовков безопасности CSP, X-Frame-Options, X-Content-Type-Options пройден.'),
            (datetime(2026, 12, 14, 11, 48, 30), owner, 'EXECUTIVE_REVIEW', 'INFO', '10.24.0.5', 'Сформирован годовой отчет по защищенным программам Executive MBA за 2026 год.'),
            (datetime(2026, 12, 23, 16, 30, 0), admin, 'AUDIT_CHAIN_VERIFIED', 'INFO', '10.24.0.10', 'Подтверждена целостность цепочки SHA-256 журнала аудита ИБ.'),
        ]

        for ts, usr, action, status, ip, details in audit_events:
            AuditLog.log_event(
                action=action,
                details=details,
                status=status,
                user=usr,
                ip_address=ip,
                created_at=ts,
                commit=False,
            )
            db.session.flush()

        # 10. Представление v_course_analytics_2026
        db.session.execute(text(VIEW_ANALYTICS_SQL))
        db.session.commit()

        print('[OK] База данных bizschool_db успешно заполнена.')
        print(f'closed_course={closed_course.code} (id={closed_course.id})')
        print(f'closed_lecture_id={closed_lecture.id}')
        print(f'closed_case_id={closed_case.id}')


if __name__ == '__main__':
    seed(reset='--reset' in sys.argv)
