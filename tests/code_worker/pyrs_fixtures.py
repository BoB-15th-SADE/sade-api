"""Development fixture of the FastAPI / Rust work (stage 2): Rust agent -> FastAPI api-a -> FastAPI api-b, PostgreSQL,
Redis. Every S3CR3T value is a planted secret that must not appear in any output."""

import json

FLOWS = {
    "compose.yaml": """services:
  agent:
    build: ./agent
    environment:
      API_A_URL: http://api-a:8000
      AGENT_TOKEN: S3CR3T-AGENT-TOKEN
  api-a:
    build: ./api-a
    command: uvicorn app.main:app --host 0.0.0.0 --port 8000
    environment:
      API_B_URL: http://api-b:9000
      DATABASE_URL: postgresql://app:S3CR3T-PG@db:5432/orders?sslmode=disable&password=S3CR3T-Q
      REDIS_URL: redis://:S3CR3T-RD@cache:6379/0
  api-b:
    build: ./api-b
    command: ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "9000"]
  db:
    image: postgres:16
    environment:
      POSTGRES_PASSWORD: S3CR3T-PG
  cache:
    image: redis:7
    command: redis-server --requirepass S3CR3T-RD
""",
    "agent/Cargo.toml": """[package]
name = "agent"
version = "0.1.0"
edition = "2021"

[dependencies]
reqwest = { version = "0.12", features = ["json"] }
tokio = { version = "1", features = ["full"] }
""",
    "agent/src/main.rs": """use std::env;

const TOKEN: &str = "S3CR3T-RUST-BEARER";

#[tokio::main]
async fn main() -> Result<(), reqwest::Error> {
    let base = env::var("API_A_URL").unwrap_or_else(|_| "http://localhost:8000".to_string());
    let client = reqwest::Client::new();
    client.post(format!("{}/orders", base)).bearer_auth(TOKEN).json(&serde_json::json!({"item": "a"})).send().await?;
    let id = 7;
    client.get(format!("{base}/orders/{}", id)).send().await?;
    let unsent = client.delete(format!("{}/orders/1", base));
    Ok(())
}
""",
    "api-a/requirements.txt": "fastapi==0.115.0\nuvicorn\nhttpx\nasyncpg\nredis\n",
    "api-a/app/__init__.py": "",
    "api-a/app/main.py": """from fastapi import FastAPI

from app.routers import orders

app = FastAPI()
app.include_router(orders.router, prefix="/orders")
""",
    "api-a/app/routers/__init__.py": "",
    "api-a/app/routers/orders.py": """from fastapi import APIRouter
from pydantic import BaseModel

from app import cache, clients, db

router = APIRouter(tags=["orders"])


class Order(BaseModel):
    item: str


@router.post("")
async def create_order(order: Order):
    order_id = await db.save(order)
    await clients.notify(order_id)
    return {"id": order_id}


@router.get("/{order_id}")
async def get_order(order_id: int):
    cached = await cache.client.get(f"order:{order_id}")
    if cached:
        return {"id": order_id, "item": cached}
    await cache.client.set(f"order:{order_id}", "x", ex=60)
    return {"id": order_id}
""",
    "api-a/app/db.py": """import os

import asyncpg

DATABASE_URL = os.environ["DATABASE_URL"]


async def save(order):
    conn = await asyncpg.connect(DATABASE_URL)
    return await conn.fetchval("INSERT INTO orders (item) VALUES ($1) RETURNING id", order.item)
""",
    "api-a/app/cache.py": """import os

import redis.asyncio as redis

client = redis.from_url(os.getenv("REDIS_URL", "redis://localhost:6379/0"))
""",
    "api-a/app/clients.py": """import os

import httpx

API_B = os.getenv("API_B_URL", "http://localhost:9000")


async def notify(order_id: int):
    async with httpx.AsyncClient() as client:
        await client.post(f"{API_B}/notifications", json={"order": order_id})
""",
    "api-b/requirements.txt": "fastapi\nuvicorn\n",
    "api-b/main.py": """from fastapi import FastAPI

app = FastAPI()


@app.post("/notifications")
def notify(payload: dict):
    return {"ok": True}
""",
}


def snapshot(files: dict[str, str] = FLOWS):
    from sade_code_worker.github_source_reader import SourceSnapshot
    return SourceSnapshot("acme/flows", "https://github.com/acme/flows", "a" * 40, None, dict(files))


def dump(artifacts: dict) -> str:
    return json.dumps(artifacts, ensure_ascii=False, sort_keys=True)
