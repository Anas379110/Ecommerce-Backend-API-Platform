import os, sys, time
os.environ["DATABASE_URL"] = "sqlite:///./test_api.db"
os.environ["JWT_SECRET"] = "unit-secret"
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from fastapi.testclient import TestClient
from app import main
from app.main import app

c = TestClient(app)


def reg(email, role, shop=""):
    return c.post("/api/auth/register", json={"email": email, "password": "password123", "role": role, "shop": shop}).json()


def hd(t):
    return {"Authorization": "Bearer " + t["access_token"]}


def test_auth_rules():
    assert c.get("/api/me").status_code == 401
    assert c.get("/api/me", headers={"Authorization": "Bearer abc.def.ghi"}).status_code == 401
    assert c.post("/api/auth/register", json={"email": "v@x.io", "password": "password123", "role": "vendor"}).status_code == 422
    t = reg("a@x.io", "customer")
    assert c.get("/api/me", headers=hd(t)).json()["role"] == "customer"
    assert c.post("/api/auth/register", json={"email": "A@x.io", "password": "password123", "role": "customer"}).status_code == 409
    assert c.post("/api/auth/login", json={"email": "a@x.io", "password": "wrongpass1"}).status_code == 401
    assert c.post("/api/auth/login", json={"email": "a@x.io", "password": "password123"}).status_code == 200


def test_refresh_rotation_and_reuse():
    t = reg("r@x.io", "customer")
    n = c.post("/api/auth/refresh", json={"refresh_token": t["refresh_token"]})
    assert n.status_code == 200
    again = c.post("/api/auth/refresh", json={"refresh_token": t["refresh_token"]})  # reuse
    assert again.status_code == 401
    assert c.post("/api/auth/refresh", json={"refresh_token": n.json()["refresh_token"]}).status_code == 401  # family revoked
    assert c.post("/api/auth/refresh", json={"refresh_token": t["access_token"]}).status_code == 401  # wrong type


def test_expired_access_token():
    old = main.ACCESS_TTL
    main.ACCESS_TTL = -5
    t = reg("e@x.io", "customer")
    main.ACCESS_TTL = old
    assert c.get("/api/me", headers=hd(t)).status_code == 401


def test_marketplace_flow():
    v1, v2, cu = reg("v1@x.io", "vendor", "Shop One"), reg("v2@x.io", "vendor", "Shop Two"), reg("cu@x.io", "customer")
    p1 = c.post("/api/products", headers=hd(v1), json={"name": "A", "price": 1000, "stock": 5}).json()["id"]
    p2 = c.post("/api/products", headers=hd(v2), json={"name": "B", "price": 250, "stock": 1}).json()["id"]
    assert c.post("/api/products", headers=hd(cu), json={"name": "C", "price": 1, "stock": 1}).status_code == 403
    assert len(c.get("/api/products").json()) >= 2
    assert c.post("/api/orders", headers=hd(v1), json={"lines": [{"product_id": p1, "qty": 1}]}).status_code == 403
    assert c.post("/api/orders", headers=hd(cu), json={"lines": [{"product_id": p2, "qty": 2}]}).status_code == 409
    o = c.post("/api/orders", headers=hd(cu), json={"lines": [{"product_id": p1, "qty": 2}, {"product_id": p2, "qty": 1}, {"product_id": p1, "qty": 1}]}).json()
    assert o["total"] == 3 * 1000 + 250 and len(o["vendors"]) == 2
    stock = {p["id"]: p["stock"] for p in c.get("/api/products").json()}  # cache cleared by the order
    assert stock[p1] == 2 and stock[p2] == 0
    assert c.get("/api/orders", headers=hd(v1)).json()[0]["vendor_total"] == 3000
    assert c.get("/api/orders", headers=hd(v2)).json()[0]["vendor_total"] == 250
    assert c.get("/api/orders", headers=hd(cu)).json()[0]["total"] == 3250
