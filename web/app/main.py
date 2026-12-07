import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from fastapi import FastAPI, Header, HTTPException, Depends, Query
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import select, func
from .db import engine, Session, Base
from .models import User, RefreshToken, Product, Order, OrderLine

Base.metadata.create_all(engine)
app = FastAPI(title="Multi-vendor E-Commerce API", description="JWT access tokens with refresh-token rotation, vendors, products, orders.")
STATIC = os.path.join(os.path.dirname(__file__), "static")
JWT_SECRET = os.environ.get("JWT_SECRET", "")
ACCESS_TTL = int(os.environ.get("ACCESS_TTL", "900"))
REFRESH_TTL = int(os.environ.get("REFRESH_TTL", "1209600"))
CACHE_TTL = float(os.environ.get("CACHE_TTL", "30"))
_cache = {}  # key -> (expires, value); in-process, per instance


def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def unb64(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def sign(payload):
    if not JWT_SECRET:
        raise HTTPException(500, "JWT_SECRET is not set")
    h = b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    p = b64(json.dumps(payload).encode())
    sig = hmac.new(JWT_SECRET.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest()
    return f"{h}.{p}.{b64(sig)}"


def verify(token, typ):
    try:
        h, p, s = token.split(".")
        good = hmac.new(JWT_SECRET.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest()
        if not JWT_SECRET or not hmac.compare_digest(good, unb64(s)):
            raise ValueError
        pl = json.loads(unb64(p))
        if pl.get("typ") != typ or pl.get("exp", 0) < time.time():
            raise ValueError
        return pl
    except Exception:
        raise HTTPException(401, "invalid or expired token")


def hash_pw(pw, salt=None):
    salt = salt or secrets.token_bytes(16)
    d = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 120_000)
    return f"{salt.hex()}${d.hex()}"


def check_pw(pw, stored):
    salt, _ = stored.split("$")
    return hmac.compare_digest(hash_pw(pw, bytes.fromhex(salt)), stored)


def db():
    s = Session()
    try:
        yield s
    finally:
        s.close()


def user(authorization: str = Header(default=""), s=Depends(db)):
    if not authorization.startswith("Bearer "):
        raise HTTPException(401, "bearer token required")
    pl = verify(authorization[7:], "access")
    u = s.get(User, pl["sub"])
    if not u:
        raise HTTPException(401, "unknown user")
    return u


def issue(s, u, family=None):
    family = family or secrets.token_hex(8)
    jti = secrets.token_hex(12)
    now = int(time.time())
    s.add(RefreshToken(jti=jti, user_id=u.id, family=family))
    s.commit()
    return {"access_token": sign({"sub": u.id, "role": u.role, "typ": "access", "exp": now + ACCESS_TTL}),
            "refresh_token": sign({"sub": u.id, "jti": jti, "fam": family, "typ": "refresh", "exp": now + REFRESH_TTL}),
            "token_type": "bearer", "expires_in": ACCESS_TTL}


class RegisterIn(BaseModel):
    email: str = Field(pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$", max_length=160)
    password: str = Field(min_length=8, max_length=100)
    role: str = Field(pattern="^(customer|vendor)$")
    shop: str = Field(default="", max_length=120)


class LoginIn(BaseModel):
    email: str
    password: str


class RefreshIn(BaseModel):
    refresh_token: str


class ProductIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    price: int = Field(gt=0, le=10_000_000)
    stock: int = Field(ge=0, le=1_000_000)
    description: str = Field(default="", max_length=2000)


class OLine(BaseModel):
    product_id: int
    qty: int = Field(gt=0, le=99)


class OrderIn(BaseModel):
    lines: list[OLine] = Field(min_length=1, max_length=50)


@app.get("/health")
def health(s=Depends(db)):
    return {"status": "ok", "users": s.scalar(select(func.count(User.id))), "jwt_configured": bool(JWT_SECRET)}


@app.post("/api/auth/register")
def register(b: RegisterIn, s=Depends(db)):
    if s.scalars(select(User).where(User.email == b.email.lower())).first():
        raise HTTPException(409, "email already registered")
    if b.role == "vendor" and not b.shop:
        raise HTTPException(422, "vendors need a shop name")
    u = User(email=b.email.lower(), pw=hash_pw(b.password), role=b.role, shop=b.shop)
    s.add(u)
    s.commit()
    return issue(s, u)


@app.post("/api/auth/login")
def login(b: LoginIn, s=Depends(db)):
    u = s.scalars(select(User).where(User.email == b.email.lower())).first()
    if not u or not check_pw(b.password, u.pw):
        raise HTTPException(401, "wrong email or password")
    return issue(s, u)


@app.post("/api/auth/refresh")
def refresh(b: RefreshIn, s=Depends(db)):
    pl = verify(b.refresh_token, "refresh")
    t = s.scalars(select(RefreshToken).where(RefreshToken.jti == pl["jti"])).first()
    if not t or t.revoked:
        raise HTTPException(401, "refresh token revoked")
    if t.used:
        # reuse of a rotated token: revoke the whole family
        for x in s.scalars(select(RefreshToken).where(RefreshToken.family == t.family)):
            x.revoked = True
        s.commit()
        raise HTTPException(401, "refresh token reuse detected; session revoked")
    t.used = True
    u = s.get(User, t.user_id)
    s.commit()
    return issue(s, u, t.family)


@app.get("/api/me")
def me(u=Depends(user)):
    return {"id": u.id, "email": u.email, "role": u.role, "shop": u.shop}


@app.post("/api/products")
def add_product(b: ProductIn, u=Depends(user), s=Depends(db)):
    if u.role != "vendor":
        raise HTTPException(403, "vendors only")
    p = Product(vendor_id=u.id, **b.model_dump())
    s.add(p)
    s.commit()
    _cache.clear()
    return {"id": p.id}


@app.get("/api/products")
def products(vendor_id: int | None = None, max_price: int | None = Query(default=None, gt=0), s=Depends(db)):
    key = ("p", vendor_id, max_price)
    hit = _cache.get(key)
    if hit and hit[0] > time.time():
        return hit[1]
    st = select(Product, User.shop).join(User, User.id == Product.vendor_id).order_by(Product.id)
    if vendor_id:
        st = st.where(Product.vendor_id == vendor_id)
    if max_price:
        st = st.where(Product.price <= max_price)
    out = [{"id": p.id, "name": p.name, "price": p.price, "stock": p.stock, "vendor_id": p.vendor_id, "shop": shop} for p, shop in s.execute(st)]
    _cache[key] = (time.time() + CACHE_TTL, out)
    return out


@app.post("/api/orders")
def order(b: OrderIn, u=Depends(user), s=Depends(db)):
    if u.role != "customer":
        raise HTTPException(403, "customers only")
    need = {}
    for l in b.lines:
        need[l.product_id] = need.get(l.product_id, 0) + l.qty
    prods = {}
    for pid, q in need.items():
        p = s.get(Product, pid)
        if not p:
            raise HTTPException(404, f"product {pid} not found")
        if p.stock < q:
            raise HTTPException(409, f"{p.name}: only {p.stock} in stock")
        prods[pid] = p
    total = sum(prods[pid].price * q for pid, q in need.items())
    o = Order(customer_id=u.id, total=total)
    s.add(o)
    s.flush()
    for pid, q in need.items():
        p = prods[pid]
        p.stock -= q
        s.add(OrderLine(order_id=o.id, product_id=pid, vendor_id=p.vendor_id, qty=q, price=p.price))
    s.commit()
    _cache.clear()
    return {"id": o.id, "total": total, "vendors": sorted({prods[pid].vendor_id for pid in need})}


@app.get("/api/orders")
def my_orders(u=Depends(user), s=Depends(db)):
    if u.role == "customer":
        return [{"id": o.id, "total": o.total} for o in s.scalars(select(Order).where(Order.customer_id == u.id).order_by(Order.id.desc()).limit(50))]
    rows = s.execute(select(OrderLine.order_id, func.sum(OrderLine.qty * OrderLine.price)).where(OrderLine.vendor_id == u.id)
                     .group_by(OrderLine.order_id).order_by(OrderLine.order_id.desc()).limit(50)).all()
    return [{"id": oid, "vendor_total": int(t)} for oid, t in rows]


@app.get("/")
def index():
    return FileResponse(os.path.join(STATIC, "index.html"))


app.mount("/static", StaticFiles(directory=STATIC), name="static")
