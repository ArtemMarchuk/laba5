# OrderAPI — DevSecOps training lab

> Навчальний застосунок із навмисними дефектами. Використовувати лише локально або в ізольованому навчальному середовищі. Не розгортати публічний API. Усі облікові записи та дані вигадані.

## 1. Запуск

\`\`\`bash
docker compose up --build
\`\`\`

Для зупинки та видалення навчального контейнера: \`docker compose down\`. База не має постійного volume.

У Windows PowerShell команди \`docker\` ідентичні. Для HTTP-запитів використовуйте \`curl.exe\`, Postman або Python. Health: \`http://localhost:8000/health\`.

| Метод | Шлях | Призначення |
|---|---|---|
| POST | /api/login | Bearer token, 30 хв |
| GET | /api/products | Товари |
| GET | /api/products/search?q=Mouse | Пошук |
| GET | /api/orders | Власні замовлення |
| GET | /api/orders/1 | Замовлення за ID |
| POST | /api/orders | Створення замовлення |
| GET | /health | Доступність |

Дані для входу: \`alice / alice-demo-password\` (замовлення 1), \`bob / bob-demo-password\` (замовлення 2). Тіло login: \`{"username":"alice","password":"alice-demo-password"}\`. Решта API, крім health, потребує заголовка \`Authorization: Bearer TOKEN\`. Створення замовлення: \`{"product_id":1,"quantity":2}\`.

## 2. Тести

\`\`\`bash
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows: .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt -r requirements-dev.txt
python -m pytest -q tests/test_functional.py
python -m pytest -q tests/test_security.py
\`\`\`

Очікування початкової версії: 6 функціональних тестів проходять; 6 security-тестів проходять, 2 перевірки власника замовлення не проходять. Кожен тест використовує нову SQLite БД.

## 3. GitHub Actions: CI, CD та DAST

### CI — Security CI

Запускається автоматично:
- на кожен push у гілки репозиторію;
- на створення та оновлення Pull Request до \`main\`.

Виконує функціональні й security-тести, Bandit, Gitleaks, pip-audit, Trivy Configuration, Docker Build, Trivy Image Scan та SBOM Generation. Результати зберігаються в artifact \`security-reports\`.

Для push у \`main\`, якщо CI завершився успішно, додатково зберігається artifact \`orderapi-image\` — саме той Docker image, який пройшов Trivy Image Scan. CI не публікує його в GHCR.

### CD — Secure Release

Запускається автоматично після успішного завершення \`Security CI\` для push у \`main\`, тобто після Merge PR або прямого push.

CD:
1. Завантажує звіти та Docker image з конкретного запуску CI.
2. Перевіряє commit SHA, SHA-256 архіву та Docker image ID.
3. Повторно оцінює зібрані результати в режимі Enforcement (сканери повторно не запускаються).
4. Публікує той самий перевірений образ у \`ghcr.io/OWNER/REPOSITORY:COMMIT_SHA\`.

CD не перебудовує застосунок. Принцип: **Build once, scan once, promote the same artifact**.

Ручний запуск: **Actions → Secure Release → Run workflow**. Поле \`ci_run_id\` можна залишити порожнім — тоді буде обрано останній успішний запуск Security CI для push у \`main\`. За потреби можна вказати конкретний ID запуску.

### DAST — DAST Security Scan

Окремий workflow на основі OWASP ZAP API Scan та \`openapi.yaml\`.

| Тригер | Профіль | Що виконується |
|---|---|---|
| Pull Request до main | Baseline | Імпорт OpenAPI та пасивний аналіз, без активних атак |
| Щопонеділка о 02:00 UTC | Full | Активне API-сканування |
| Ручний запуск | Baseline або Full | Профіль обирається в Actions |

DAST запускає OrderAPI в ізольованій Docker network, створює тимчасовий токен тестового користувача Alice та передає його ZAP через тимчасову конфігурацію Replacer. Токен не зберігається в репозиторії або звітах.

HTML, JSON та Markdown звіти завантажуються як artifact \`dast-reports\`. Зараз DAST є інформаційним workflow і не змінює CI Security Gate. ZAP не замінює Pytest-перевірки BOLA: для підтвердження контролю власника замовлення використовуються окремі security-тести.

### Security Gate та Branch Protection

1. У початковому навчальному стані \`security/policy.json\` використовує \`report-only\`: findings відображаються, але не блокують CI; помилки інструментів і функціональні тести блокують.
2. Для Enforcement змініть \`mode\` на \`enforce\`.
3. У Settings → Rules → Rulesets (або Branch protection) зробіть check \`security-gate\` обов'язковим для Pull Request до \`main\`.
4. Не вимикайте та не послаблюйте політику лише для того, щоб отримати зелений результат.

## 4. Політика та обмеження

- Bandit: усі findings у \`app/\`; Gitleaks: snapshot \`app/\`, стандартні + навчальне правило. Це не сканування Git history або всього репозиторію; їх можна додати окремо.
- pip-audit: усі відомі findings у runtime-залежностях, включно з транзитивними. Dev-залежності не входять до runtime-образу.
- Trivy: HIGH/CRITICAL misconfigurations; HIGH/CRITICAL image vulnerabilities із доступним виправленням (\`--ignore-unfixed\`). Невиправні CVE та нижчі рівні не є частиною цього навчального gate; для повного аудиту запустіть сканування без фільтрів.
- CVE-бази змінюються. Результати SCA та Image Scanning потрібно перевіряти перед заняттям. Scanner images та базовий образ не зафіксовані за digest; GitHub Actions зафіксовані за commit SHA. Це навчальний, не production pipeline.
- У власному студентському репозиторії власник може змінити правила або workflow. Реальний незалежний enforcement потребує захищеної політики, незалежного review та обмеження адміністративного доступу.
- Відсутність findings не доводить безпечність застосунку. SBOM — інвентаризація, не сертифікат безпеки.

## 5. Візуальні звіти

Після завершення workflow відкрийте **Actions → потрібний запуск → Summary**. Там відображається рішення Security Gate та статус кожної перевірки.

У розділі **Artifacts**:
- \`security-reports\` — HTML/Markdown summary, JSON/XML звіти сканерів та SBOM;
- \`orderapi-image\` — Docker image archive і metadata для CD (лише успішний CI на \`main\`);
- \`dast-reports\` — HTML, JSON та Markdown звіти OWASP ZAP;
- \`release-evidence\` — результати перевірки та публікації CD.

HTML звіт автономний і відкривається локально в браузері. Відсутність даних не означає успішну перевірку.

Для генерації звіту з уже завантажених результатів:

\`\`\`bash
python security/report.py --reports reports
\`\`\`

Генератор не змінює \`status.json\`, \`gate.json\`, політику або результати сканування.
