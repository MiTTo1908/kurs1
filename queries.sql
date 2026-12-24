-- Аналитические SQL-запросы и представление для защищенной ИС «Бизнес-школа» (BizSchoolPro, 2026)
-- Подключение: psql postgresql://bizschool_user:bizschool_pass_2026@localhost:5432/bizschool_db

-- 1. Создание представления аналитики курсов за 2026 год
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

-- 2. Сводные счетчики всех 9 таблиц схемы
SELECT 'users' AS table_name, COUNT(*) AS rows_count FROM users
UNION ALL SELECT 'business_courses', COUNT(*) FROM business_courses
UNION ALL SELECT 'lectures', COUNT(*) FROM lectures
UNION ALL SELECT 'enrollments', COUNT(*) FROM enrollments
UNION ALL SELECT 'business_cases', COUNT(*) FROM business_cases
UNION ALL SELECT 'case_submissions', COUNT(*) FROM case_submissions
UNION ALL SELECT 'lecture_access_logs', COUNT(*) FROM lecture_access_logs
UNION ALL SELECT 'user_sessions', COUNT(*) FROM user_sessions
UNION ALL SELECT 'audit_logs', COUNT(*) FROM audit_logs;

-- 3. Топ курсов по активности просмотров и блокировкам защиты контента (2026)
SELECT
    course_code,
    course_title,
    access_tier,
    enrolled_students,
    stream_views,
    case_views,
    security_blocks,
    avg_view_minutes
FROM v_course_analytics_2026;

-- 4. Анализ заблокированных попыток скачивания, копирования и невалидных токенов
SELECT
    c.code AS course_code,
    a.access_type,
    COUNT(*) AS events_count,
    MIN(a.accessed_at) AS first_seen,
    MAX(a.accessed_at) AS last_seen
FROM lecture_access_logs a
JOIN business_courses c ON c.id = a.course_id
WHERE a.access_type IN ('download_blocked', 'copy_blocked', 'token_rejected')
GROUP BY c.code, a.access_type
ORDER BY events_count DESC;

-- 5. Контроль хранения паролей PBKDF2-HMAC-SHA256 (600 000 итераций) и шифротекстов Fernet
SELECT
    username,
    role,
    LEFT(password_hash, 22) AS hash_algo_prefix,
    LEFT(phone, 12) AS phone_fernet_prefix
FROM users
WHERE username IN ('owner_bs', 'admin_bs', 'lecturer_volkov', 'student_petrov')
ORDER BY id;

-- 6. Контроль шифрования коммерческого контента лекций и имитовставок HMAC-SHA256
SELECT
    l.id,
    c.code AS course_code,
    l.module_number,
    l.material_classification,
    LEFT(l.protected_content_enc, 12) AS content_fernet_prefix,
    LENGTH(l.hmac_signature) AS hmac_len
FROM lectures l
JOIN business_courses c ON c.id = l.course_id
ORDER BY l.id
LIMIT 10;

-- 7. Проверка цепочки хешей SHA-256 журнала аудита ИБ (последние записи)
SELECT
    id,
    created_at,
    username_snapshot,
    action,
    status,
    LEFT(prev_hash, 12) AS prev_hash_prefix,
    LEFT(curr_hash, 12) AS curr_hash_prefix
FROM audit_logs
ORDER BY id DESC
LIMIT 10;

-- 8. Проверка изоляции student_petrov (зачислен только на курсы #1 и #2)
SELECT
    u.username,
    c.id AS course_id,
    c.code AS course_code,
    c.access_tier,
    e.status,
    e.progress_pct
FROM enrollments e
JOIN users u ON u.id = e.student_id
JOIN business_courses c ON c.id = e.course_id
WHERE u.username = 'student_petrov'
ORDER BY c.id;
