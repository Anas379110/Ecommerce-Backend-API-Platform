# Scalable E-Commerce Backend API Platform
**Scalable E-Commerce Backend API Platform** · Classification: Backend

> The source code is not published in this repository.

## Project overview
Multi-vendor sales API: vendors, products and orders behind token-based authentication.

## Highlights
- JWT + OAuth2 with Refresh Token rotation
- Cached product listing (see the measured numbers below)
- Docker image, deployed on a free Render service

## Role
Backend Developer: design and build backend services and APIs, manage databases and caching, implement authentication and security, and optimize performance.

## Technologies used
ASP.NET Core, EF Core, Dapper, PostgreSQL, Redis, Docker, Kubernetes, Swagger

Details in [TECHSTACK.md](./TECHSTACK.md).

## Running web service (`web/`)

The original repository is a design overview with no source code. The `web/` folder adds a working API for the same domain. It is a separate implementation (Python, FastAPI, SQLAlchemy) and is not the ASP.NET Core, EF Core, Dapper, Redis or Kubernetes stack in the overview. The throughput and latency figures that appeared in the overview were removed because they were never measured.

What it does:
- Register and log in as a customer or a vendor. Passwords are hashed with PBKDF2.
- JWT (HS256) access tokens and refresh tokens with rotation. Reusing an already-rotated refresh token revokes the whole session family. It is plain JWT, not a full OAuth2 server.
- Vendors create products. Customers place multi-vendor orders: stock is checked and reduced, and each order line records its vendor. Vendors see their own share of each order.
- Product listing cache (in-process, 30 s TTL, cleared on writes). Measured locally on SQLite with 500 products, in-process test client: median 9.6 ms uncached, 6.4 ms cached. This is not a load test and says nothing about production throughput.
- Interactive API docs (Swagger) at `/docs`. Prices are integer cents.

What it does not include: Redis, Dapper, Kubernetes, autoscaling, a full OAuth2 provider, email verification, payments, and any load or scale testing.

Run locally with Docker:

```
cd web
docker build -t ecommerce-api .
docker run -p 8000:8000 -e JWT_SECRET=change-me-please ecommerce-api
```

Set `DATABASE_URL` to use PostgreSQL; without it the service uses a local SQLite file. Tests: `cd web && python -m pytest tests`.
