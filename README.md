# OrderAPI — DevSecOps training lab

> Навчальний застосунок із навмисними дефектами. Використовувати лише локально або в ізольованому навчальному середовищі. Не розгортати публічний API. Усі облікові записи та дані вигадані.

## 1. Запуск

```bash
docker compose up --build
```

Для зупинки та видалення навчального контейнера: `docker compose down`. База не має постійного volume.

У Windows PowerShell команди `docker` ідентичні. Для HTTP-запитів використовуйте `curl.exe`, Postman або Python. Health: `http://localhost:8000/health`.

| Метод | Шлях | Призначення |
|---|---|---|
| POST | /api/login | Bearer token, 30 хв |
| GET | /api/products | Товари |
| GET | /api/products/search?q=Mouse | Пошук |
| GET | /api/orders | Власні замовлення |
| GET | /api/orders/1 | Замовлення за ID |
| POST | /api/orders | Створення замовлення |
| GET | /health | Доступність |

Дані для входу: `alice / alice-demo-password` (замовлення 1), `bob / bob-demo-password` (замовлення 2). Тіло login: `{"username":"alice","password":"alice-demo-password"}`. Решта API, крім health, потребує заголовка `Authorization: Bearer TOKEN`. Створення замовлення: `{"product_id":1,"quantity":2}`.

## 2. Тести

```bash
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows: .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt -r requirements-dev.txt
python -m pytest -q tests/test_functional.py
python -m pytest -q tests/test_security.py
```

Очікування початкової версії: 6 функціональних тестів проходять; 6 security-тестів проходять, 2 перевірки власника замовлення не проходять. Кожен тест використовує нову SQLite БД.

## 3. GitHub Actions

Створіть публічний навчальний репозиторій з вмісту цієї директорії. Не додавайте реальні дані або ключі. Увімкніть Actions. Перший запуск Security CI збирає звіти в artifact `security-reports`. Secure Release використовує окрему сувору політику і не публікує образ, якщо є порушення.

1. **Report Only:** знайдіть результати Bandit, Gitleaks, pip-audit, Trivy, Pytest та SBOM. `reports/status.json` відрізняє `passed`, `findings`, `error`. Збій інструмента блокує навіть report-only. Функціональні тести також обов’язкові.
2. **Enforcement:** змініть `mode` у `security/policy.json` на `enforce`. У Settings → Branches або Rulesets налаштуйте PR і required status check `security-gate`, без bypass; для першого налаштування політики спочатку інтегруйте зміну, а потім увімкніть required check. Не знижуйте політику в наступних PR.
3. **Remediation:** усуньте знахідки статичних сканерів, залежностей та контейнера. Не змінюйте тести, щоб приховати помилку. Перевірте, чи gate все ще заблоковано через authorization tests.
4. **Authorization:** виправте перевірку власника, повторіть тести; інтегруйте PR лише після успішного gate.
5. **Release:** після merge у main окремий workflow повторно збирає, перевіряє, створює SBOM і публікує той самий локальний образ у `ghcr.io/OWNER/REPOSITORY:COMMIT_SHA`. Пакет може бути приватним за замовчуванням.

## 4. Політика та обмеження

- Bandit: усі findings у `app/`; Gitleaks: snapshot `app/`, стандартні + навчальне правило. Це не сканування Git history або всього репозиторію; їх можна додати окремо.
- pip-audit: усі відомі findings у runtime-залежностях, включно з транзитивними. Dev-залежності не входять до runtime-образу.
- Trivy: HIGH/CRITICAL misconfigurations; HIGH/CRITICAL image vulnerabilities із доступним виправленням (`--ignore-unfixed`). Невиправні CVE та нижчі рівні не є частиною цього навчального gate; для повного аудиту запустіть сканування без фільтрів.
- CVE-бази змінюються. Оновлення Flask, Gunicorn та базового образу необхідно повторно перевірити перед заняттям. Теги scanner images і базовий образ не зафіксовані за digest; Actions зафіксовані за SHA. Це навчальний, не production pipeline.
- У власному студентському репозиторії власник може змінити правила або workflow. Реальний незалежний enforcement потребує захищеної політики, незалежного review та обмеження адміністративного доступу.
- Відсутність findings не доводить безпечність застосунку. SBOM — інвентаризація, не сертифікат безпеки.

## 5. Візуальні звіти

Після завершення workflow відкрийте **Actions → потрібний запуск → Summary**.
Там відображається рішення Security Gate та статус кожної перевірки, навіть
якщо gate заблокував випуск. У розділі **Artifacts** завантажте `security-reports`,
розпакуйте архів і відкрийте `security-report.html` у браузері. Звіт автономний,
не потребує мережі та містить деталізацію результатів, пошук і перелік SBOM.
`summary.md` — копія короткого звіту. Відсутність даних не означає успішну перевірку.

Для генерації з уже завантажених звітів (без встановлення залежностей):

```bash
python security/report.py --reports reports
```

Генератор не змінює `status.json`, `gate.json`, політику або результати сканування.
