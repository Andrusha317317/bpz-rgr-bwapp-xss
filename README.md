# РГР з дисципліни «Безпека програмного забезпечення»

**Варіант 20:** bWAPP (PHP), профіль аудиту — **XSS усіх типів**
**Виконав:** Регеша А., група ІП-33

Репозиторій містить середовище розгортання, докази експлуатації, виправлення,
регресійні тести та результати сканування «до/після».

**Звіт:** [docs/report/RGR_BPZ_variant20_Regesha.pdf](docs/report/RGR_BPZ_variant20_Regesha.pdf)
**Коміт, що відповідає зданій роботі:** `a7b4c58` (тег `rgr-v1.0`)

## Що знайдено і виправлено

| ID | Вразливість | Тип | Файл | CWE | CVSS 3.1 |
|----|-------------|-----|------|-----|----------|
| V1 | Відбита XSS через GET | Reflected | `xss_get.php` | CWE-79 | 6.1 |
| V2 | Відбита XSS через POST | Reflected | `xss_post.php` | CWE-79 | 6.1 |
| V3 | Відбита XSS через `PHP_SELF` | Reflected | `xss_php_self.php` | CWE-79 | 6.1 |
| V4 | XSS у JSON/JS-контексті, обхід рівня high | Reflected / DOM | `xss_json.php` | CWE-79 | 6.1 |
| V5 | DOM XSS через `eval()`, обхід рівня medium | DOM | `xss_eval.php` | CWE-95, CWE-79 | 6.1 |
| V6 | Збережена XSS у блозі | Stored | `xss_stored_1.php` | CWE-79 | 7.6 |
| V7 | Збережена XSS через User-Agent | Stored | `xss_stored_4.php` | CWE-79 | 5.4 |
| V8 | Рівень захисту в cookie клієнта; PHPSESSID без HttpOnly | Конфігурація | усі `xss_*.php` | CWE-602, CWE-1004 | 5.4 / 3.1 |
| SCA | jQuery 1.4.4 з відомими CVE | Залежність | `js/` | CWE-1104 | 4.7 |

Тим самим способом виправлено ще `xss_referer.php`, `xss_user_agent.php`,
`xss_custom_header.php`, `xss_ajax_1-2.php` + `js/xss_ajax_1.js`.

Суть виправлення: вивід завжди кодується функціями `xss_safe_html()` /
`xss_safe_js()` (`app/functions_external.php`) незалежно від cookie
`security_level`; `eval()` прибрано; JSON будується через `json_encode`,
а в DOM вставляється через `textContent`; сесійна cookie отримала `HttpOnly`.

## Структура

```
app/                 bWAPP 2.2 (з виправленнями, див. історію комітів)
deploy/              Dockerfile, php.ini, сумісність з PHP 8, локальний запуск
docker-compose.yml   ізольований стенд (тільки 127.0.0.1, БД у внутрішній мережі)
security/            правила Semgrep під XSS, скрипт сканування, зведення результатів
poc/                 скрипт доказу експлуатованості (запит/відповідь + скріншот)
evidence/before|after  докази до і після виправлення
scans/before|after   звіти Semgrep, Retire.js, Gitleaks, pytest
tests/               регресійні тести (pytest + headless Chrome)
docs/                DFD, графіки, звіт PDF
```

## Запуск

```bash
# варіант 1: Docker
docker compose up -d --build
curl "http://127.0.0.1:8080/install.php?install=yes"   # створює БД

# варіант 2: без Docker (Linux, php + mariadb-server)
deploy/run_local.sh
```

Вхід: `bee` / `bug`, адреса `http://127.0.0.1:8080/login.php`.

## Тести і сканування

```bash
pip install -r requirements-test.txt
python -m pytest -v                       # 83 тести, потрібен запущений стенд
python poc/collect_evidence.py --out evidence/latest
security/run_scans.sh scans/latest        # semgrep, retire, gitleaks
```

Ті самі тести на оригінальному коді: 44 з 83 падають (`scans/before/pytest-before.xml`),
на виправленому — усі проходять (`scans/after/pytest-after.xml`).

## Застереження

bWAPP — навмисно вразливий навчальний застосунок (автор Malik Mesellem,
ліцензія CC BY-NC-ND 4.0). Код використано тільки з навчальною метою. Усі
перевірки виконувались лише на власному стенді в ізольованому середовищі.
