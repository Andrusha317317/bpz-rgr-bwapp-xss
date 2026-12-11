import os
import shutil

import pytest
import requests

BASE = os.environ.get("BWAPP_URL", "http://127.0.0.1:8080").rstrip("/")
CHROME = os.environ.get("CHROME", shutil.which("google-chrome") or shutil.which("chromium") or "")
LEVELS = ["0", "1", "2"]  # low, medium, high


def login(level: str = "0") -> requests.Session:
    """Вхід як bee/bug. Рівень ставимо в cookie, як це може зробити атакувальник."""
    s = requests.Session()
    r = s.post(f"{BASE}/login.php", data={"login": "bee", "password": "bug",
                                          "security_level": level, "form": "submit"})
    assert r.status_code == 200
    s.cookies.set("security_level", level, domain="127.0.0.1", path="/")
    return s


@pytest.fixture(scope="session")
def base():
    try:
        requests.get(BASE + "/login.php", timeout=3)
    except requests.RequestException:
        pytest.exit(f"bWAPP недоступний за адресою {BASE}. Запустіть deploy/run_local.sh "
                    f"або docker compose up.", returncode=2)
    return BASE


@pytest.fixture
def session_for():
    return login


@pytest.fixture(scope="session")
def browser():
    """Headless Chrome для перевірки, чи виконується JavaScript (alert)."""
    if not CHROME:
        pytest.skip("Chrome не знайдено (змінна CHROME)")
    from playwright.sync_api import sync_playwright
    with sync_playwright() as p:
        b = p.chromium.launch(executable_path=CHROME, args=["--no-sandbox", "--no-proxy-server"])
        yield b
        b.close()


@pytest.fixture
def open_page(browser):
    """Відкриває URL з сесією bee; повертає (page, список повідомлень alert)."""
    contexts = []

    def _open(url: str, level: str = "0", user_agent: str | None = None):
        s = login(level)
        ctx = browser.new_context(user_agent=user_agent)
        ctx.add_cookies([{"name": k, "value": v, "domain": "127.0.0.1", "path": "/"}
                         for k, v in s.cookies.get_dict().items()])
        contexts.append(ctx)
        page = ctx.new_page()
        alerts = []
        page.on("dialog", lambda d: (alerts.append(d.message), d.accept()))
        page.goto(url)
        page.wait_for_timeout(500)
        return page, alerts

    yield _open
    for c in contexts:
        c.close()
