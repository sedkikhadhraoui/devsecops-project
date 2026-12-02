from conftest import csrf, login


def test_health(client):
    assert client.get("/health").json == {"status": "ok"}


def test_inbox_requires_login(client):
    r = client.get("/inbox")
    assert r.status_code == 302 and "/login" in r.location


def test_login_failure(client):
    assert login(client, pwd="wrong").status_code == 401


def test_login_without_csrf_rejected(client):
    r = client.post("/login", data={"username": "alice",
                                    "password": "alice-demo"})
    assert r.status_code == 400


def test_login_and_inbox(client):
    assert login(client).status_code == 302
    r = client.get("/inbox")
    assert r.status_code == 200 and b"Welcome" in r.data


def test_open_redirect_blocked(client):
    r = client.post("/login?next=//evil.example",
                    data={"username": "alice", "password": "alice-demo",
                          "csrf_token": csrf(client)})
    assert r.location.endswith("/inbox")


def test_compose_and_read(client):
    login(client)
    r = client.post("/compose", data={"to": "bob", "subject": "Hi",
                                      "body": "<script>x</script>",
                                      "csrf_token": "tok"})
    assert r.status_code == 302
    client.post("/logout", data={"csrf_token": "tok"})
    login(client, "bob", "bob-demo")
    page = client.get("/inbox").data
    assert b"Hi" in page
    email = client.get("/email/2")
    assert b"&lt;script&gt;" in email.data  # output is escaped (no XSS)


def test_compose_unknown_recipient(client):
    login(client)
    r = client.post("/compose", data={"to": "nobody", "subject": "x",
                                      "body": "x", "csrf_token": "tok"})
    assert r.status_code == 400


def test_cannot_read_other_users_email(client):
    login(client, "bob", "bob-demo")  # email 1 is bob -> alice: allowed
    assert client.get("/email/1").status_code == 200
    client.post("/compose", data={"to": "bob", "subject": "s", "body": "b",
                                  "csrf_token": "tok"})  # bob -> bob, id 2
    client.post("/logout", data={"csrf_token": "tok"})
    login(client)
    assert client.get("/email/2").status_code == 404  # IDOR blocked


def test_search(client):
    login(client)
    assert b"Welcome" in client.get("/search?q=welcome").data
    assert b"Welcome" not in client.get("/search?q=zzz").data


def test_security_headers(client):
    h = client.get("/login").headers
    assert "default-src 'self'" in h["Content-Security-Policy"]
    assert h["X-Frame-Options"] == "DENY"


def test_metrics_exposed(client):
    login(client, pwd="bad")
    body = client.get("/metrics").data
    assert b'webmail_login_attempts_total{result="failure"}' in body
    assert b"app_request_duration_seconds_bucket" in body


def test_backslash_redirect_blocked(client):
    r = client.post("/login?next=/\evil.example",
                    data={"username": "alice", "password": "alice-demo",
                          "csrf_token": csrf(client)})
    assert r.location.endswith("/inbox")
