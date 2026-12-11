"""Регресійні тести до виправлень XSS (РГР, варіант 20, bWAPP).

Кожен тест відповідає одній підтвердженій вразливості (V1-V7) або
пов'язаному недоліку (V8). Тести проганяються на всіх трьох рівнях
security_level, бо рівень задається cookie і атакувальник може його змінити.
"""
import html
import re
import subprocess
from pathlib import Path

import pytest

from conftest import BASE, LEVELS

APP = Path(__file__).resolve().parent.parent / "app"
BS = chr(92)  # зворотний слеш

SCRIPT = "<script>alert(1)</script>"
IMG = "<img src=x onerror=alert(1)>"


def encoded(payload: str) -> list[str]:
    """Можливі правильні HTML-кодування payload (апостроф кодують по-різному)."""
    e = html.escape(payload, quote=True)
    return [e.replace("&#x27;", v) for v in ("&#x27;", "&#039;", "&apos;")]


def assert_encoded(body: str, payload: str):
    assert payload not in body, "payload повернувся без кодування"
    assert any(v in body for v in encoded(payload)), "закодованого payload у відповіді немає"


# ---------- V1. Reflected XSS (GET), xss_get.php ----------
@pytest.mark.parametrize("level", LEVELS)
@pytest.mark.parametrize("payload", [SCRIPT, IMG, "\"><svg onload=alert(1)>"])
def test_v1_reflected_get(base, session_for, level, payload):
    s = session_for(level)
    r = s.get(f"{base}/xss_get.php", params={"firstname": payload, "lastname": "x", "form": "submit"})
    assert r.status_code == 200
    assert_encoded(r.text, payload)


# ---------- V2. Reflected XSS (POST), xss_post.php ----------
@pytest.mark.parametrize("level", LEVELS)
@pytest.mark.parametrize("payload", [SCRIPT, IMG])
def test_v2_reflected_post(base, session_for, level, payload):
    s = session_for(level)
    r = s.post(f"{base}/xss_post.php", data={"firstname": payload, "lastname": "x", "form": "submit"})
    assert r.status_code == 200
    assert_encoded(r.text, payload)


# ---------- V3. Reflected XSS через PHP_SELF, xss_php_self.php ----------
@pytest.mark.parametrize("level", LEVELS)
def test_v3_php_self(base, session_for, level):
    s = session_for(level)
    r = s.get(f"{base}/xss_php_self.php/%22%3E%3Cscript%3Ealert(1)%3C/script%3E")
    assert r.status_code == 200
    assert "<script>alert(1)</script>" not in r.text
    # action форми береться з SCRIPT_NAME, а не з PATH_INFO
    assert re.search(r'<form action="/xss_php_self\.php" method="GET">', r.text)


# ---------- V4. XSS у JSON / JS-контексті, xss_json.php ----------
JSON_PAYLOADS = [
    "';alert(1);//",
    "</script><script>alert(1)</script>",
    BS + "u003cimg src=x onerror=alert(1)" + BS + "u003e",   # обхід рівня high
    "\"}]}';alert(1);//",
]


@pytest.mark.parametrize("level", LEVELS)
@pytest.mark.parametrize("payload", JSON_PAYLOADS)
def test_v4_json_server_side(base, session_for, level, payload):
    s = session_for(level)
    r = s.get(f"{base}/xss_json.php", params={"title": payload, "action": "search"})
    m = re.search(r"var JSONResponse = (.*?);\s*\n", r.text)
    assert m, "рядок з JSONResponse не знайдено"
    js = m.group(1)
    # у JS-коді немає символів, якими можна вийти з рядка чи з <script>
    for ch in "<>'":
        assert ch not in js
    assert "innerHTML" not in r.text.split("var JSONResponse")[1].split("</script>")[0]


@pytest.mark.browser
@pytest.mark.parametrize("level", LEVELS)
@pytest.mark.parametrize("payload", JSON_PAYLOADS)
def test_v4_json_in_browser(base, open_page, level, payload):
    from urllib.parse import urlencode
    page, alerts = open_page(f"{base}/xss_json.php?" + urlencode({"title": payload, "action": "search"}), level)
    assert alerts == []
    # текст показано як текст
    assert "Sorry, we don't have that movie" in page.inner_text("#result")


def test_v4_json_still_works(base, session_for):
    s = session_for("0")
    r = s.get(f"{base}/xss_json.php", params={"title": "thor", "action": "search"})
    assert "Yes! We have that movie..." in r.text


# ---------- V5. DOM XSS через eval(), xss_eval.php ----------
@pytest.mark.parametrize("level", LEVELS)
@pytest.mark.parametrize("payload", ["alert(document.cookie)", "Date());alert(1", "1)//"])
def test_v5_eval_rejects_input(base, session_for, level, payload):
    s = session_for(level)
    r = s.get(f"{base}/xss_eval.php", params={"date": payload})
    assert payload not in r.text
    assert "Invalid input detected!" in r.text


@pytest.mark.browser
@pytest.mark.parametrize("level", LEVELS)
def test_v5_eval_in_browser(base, open_page, level):
    page, alerts = open_page(f"{base}/xss_eval.php?date=alert(document.cookie)", level)
    assert alerts == []


def test_v5_eval_valid_value_works(base, session_for):
    s = session_for("0")
    r = s.get(f"{base}/xss_eval.php", params={"date": "Date()"})
    assert "document.write(Date());" in r.text


def test_v5_no_eval_in_source():
    src = (APP / "xss_eval.php").read_text(encoding="utf-8", errors="ignore")
    assert not re.search(r"eval\(\s*\"[^\"]*<\?php", src)


# ---------- V6. Stored XSS у блозі, xss_stored_1.php ----------
@pytest.mark.parametrize("level", LEVELS)
def test_v6_stored_blog(base, session_for, level):
    s = session_for(level)
    payload = f"<script>alert('blog{level}')</script>"
    s.post(f"{base}/xss_stored_1.php", data={"entry": payload, "blog": "submit", "entry_add": ""})
    body = s.get(f"{base}/xss_stored_1.php").text
    assert "<script>alert(" not in body.split('id="table_yellow"')[-1]
    assert "&lt;script&gt;alert(" in body


@pytest.mark.browser
@pytest.mark.parametrize("level", LEVELS)
def test_v6_stored_blog_in_browser(base, session_for, open_page, level):
    s = session_for(level)
    s.post(f"{base}/xss_stored_1.php",
           data={"entry": "<img src=x onerror=alert(1)>", "blog": "submit", "entry_add": ""})
    page, alerts = open_page(f"{base}/xss_stored_1.php", level)
    assert alerts == []


# ---------- V7. Stored XSS через User-Agent, xss_stored_4.php ----------
@pytest.mark.parametrize("level", LEVELS)
def test_v7_stored_user_agent(base, session_for, level):
    s = session_for(level)
    ua = f"<img src=x onerror=alert('ua{level}')>"
    s.get(f"{base}/xss_stored_4.php", headers={"User-Agent": ua})
    body = s.get(f"{base}/xss_stored_4.php", headers={"User-Agent": "pytest"}).text
    assert ua not in body
    assert any(v in body for v in encoded(ua))


@pytest.mark.browser
def test_v7_stored_user_agent_in_browser(base, open_page):
    page, alerts = open_page(f"{base}/xss_stored_4.php", "0",
                             user_agent="<svg onload=alert('ua')>")
    page.reload()
    page.wait_for_timeout(500)
    assert alerts == []


# ---------- Сторінки, виправлені тим самим способом ----------
@pytest.mark.parametrize("level", LEVELS)
def test_referer_page(base, session_for, level):
    s = session_for(level)
    r = s.get(f"{base}/xss_referer.php", headers={"Referer": SCRIPT})
    assert_encoded(r.text, SCRIPT)


@pytest.mark.parametrize("level", LEVELS)
def test_user_agent_page(base, session_for, level):
    s = session_for(level)
    r = s.get(f"{base}/xss_user_agent.php", headers={"User-Agent": SCRIPT})
    assert_encoded(r.text, SCRIPT)


@pytest.mark.parametrize("level", LEVELS)
def test_custom_header_page(base, session_for, level):
    s = session_for(level)
    r = s.get(f"{base}/xss_custom_header.php", headers={"bWAPP": SCRIPT})
    assert_encoded(r.text, SCRIPT)


@pytest.mark.parametrize("level", LEVELS)
def test_ajax_xml_backend(base, session_for, level):
    s = session_for(level)
    r = s.get(f"{base}/xss_ajax_1-2.php", params={"title": IMG})
    assert IMG not in r.text


def test_ajax_js_uses_textcontent():
    js = (APP / "js" / "xss_ajax_1.js").read_text(encoding="utf-8", errors="ignore")
    assert ".innerHTML = result" not in js
    assert ".textContent = result" in js


# ---------- V8. Сесійна cookie з HttpOnly ----------
def test_v8_session_cookie_httponly(base):
    import requests
    r = requests.post(f"{base}/login.php", data={"login": "bee", "password": "bug",
                                                 "security_level": "0", "form": "submit"},
                      allow_redirects=False)
    sc = [h for h in r.raw.headers.getlist("Set-Cookie") if h.startswith("PHPSESSID")]
    assert sc, "PHPSESSID не встановлено"
    assert "HttpOnly" in sc[0]


# ---------- Модульні тести функцій кодування (PHP CLI) ----------
def php(code: str) -> str:
    inc = str(APP / "functions_external.php").replace("'", "")
    return subprocess.run(["php", "-r", f"include '{inc}'; {code}"],
                          capture_output=True, text=True, check=True).stdout


def test_helper_safe_html():
    out = php("echo xss_safe_html('<a href=\"x\" onclick=\\'y\\'>&');")
    assert out == "&lt;a href=&quot;x&quot; onclick=&apos;y&apos;&gt;&amp;"


def test_helper_safe_js():
    out = php("echo xss_safe_js(\"</script>'\\\"&\");")
    for ch in "<>'&":
        assert ch not in out
    assert out.startswith('"') and out.endswith('"')
