import os
import re
import json

import asyncio
from concurrent.futures import ProcessPoolExecutor
from bs4 import BeautifulSoup
from publicsuffix2 import get_sld

from fastapi import FastAPI, Request, Depends
from fastapi.middleware.cors import CORSMiddleware
import uvicorn
from sqlalchemy import create_engine, Column, Integer, String, Text,Boolean
from sqlalchemy.orm import sessionmaker, DeclarativeBase, Session
from pydantic import BaseModel
import logging

from urllib.parse import urljoin, urlparse
from collections import deque
import time


# =========================
# Logging
# =========================
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# =========================
# Database Setup
# =========================
# Default to the same credentials defined in docker-compose so local runs match container behavior.
DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "postgresql+psycopg2://havina_user:SuperPass123@localhost:5432/havina_db"
)
engine = create_engine(DATABASE_URL, pool_pre_ping=True)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

class Base(DeclarativeBase):
    pass

class PageData(Base):
    __tablename__ = "page_data"
    id = Column(Integer, primary_key=True, index=True)
    url = Column(String(2048), nullable=False, index=True)
    classification = Column(Text, nullable=True)
    risk_score = Column(Integer, nullable=True)
    reason = Column(Text, nullable=True)
    evaluated = Column(Boolean, nullable=True, default=False)
    timestamp = Column(String(64), nullable=False)


def get_db():
    db: Session = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def html_content(html):
    chunk = 500
    soup = BeautifulSoup(html, "html.parser")
    # Remove scripts and styles since they aren't visible content
    for tag in soup(["script", "style"]):
        tag.decompose()
    # Extract only visible text
    data = soup.get_text(separator=' ', strip=True)
    content = data if len(data) <= chunk else data[:chunk] + '\n... (truncated)'
    return content
  
def chatgpt(prompt):
    from openai import OpenAI
    key = os.getenv("OPENAI_API_KEY")
    client = OpenAI(api_key=key)
    while True:
        try:
            messages = []
            messages.append({"role": "system", "content": """You are a cybersecurity expert specializing in phishing detection. 
                            You will receive a URL with or without its HTML content.
                            Analyze them to determine if the site is safe or not.
                            You must respond with ONLY valid JSON in this exact json format:
                            {
                             "classification": scam/suspicious/safe,
                             "risk_score": [0-100],
                             "reason": "shortest possible explanation of the primary reason for your classification"
                             }. No other text, no markdown.
                             """})
            messages.append({"role": "user", "content": prompt})
            response = client.chat.completions.create(
                model="gpt-5",
                messages=messages,
                max_completion_tokens=500,
                reasoning_effort="minimal"
            )
            return response.choices[0].message.content
        except Exception as e:
            print(f"ChatGPT API error: {e}")
            time.sleep(60)
            return None

def extract(response):
    """
    Extracts classification and risk_score from model response.
    Returns dict: {"classification": scam/suspicious/safe, "risk_score": int, "reason": str}
    """
    try:
        data = json.loads(response)
        classification = data.get("classification")
        risk_score = data.get("risk_score")
        reason = data.get("reason")
        return {"classification": classification, "risk_score": risk_score, "reason": reason}
    except Exception as e:
        print(f"Error parsing JSON: {e}")
        return None

def analysis(prompt, url):
    response = chatgpt(prompt)
    result = extract(response)
    url_str = url if url else '[unknown]'
    print(f"[ANALYSIS] Analyzing URL: {url_str}")
    print(response)
    print('analysis:', result)
    # Write result to per-URL report fil
    return result

def format(url, content):
    if isinstance(content, dict):
        result = content.copy()
        result["url"] = url
        print (result)
        return result
    else:
        print ({"url": url, "content": content})
        return {"url": url, "content": content}

def update_database(url, result):
    db: Session = SessionLocal()
    try:
        item = db.query(PageData).filter(PageData.url == url).first()
        if item:
            item.classification, item.risk_score, item.reason, item.evaluated, item.timestamp = result.get("classification"), result.get("risk_score"), result.get("reason"), False, str(time.time())
            db.commit()
            db.refresh(item)
        else:
            item = PageData(url=url, classification=result.get("classification"), risk_score=result.get("risk_score"), reason=result.get("reason"), evaluated=False, timestamp=str(time.time()))
            db.add(item)
            db.commit()
            db.refresh(item)
    finally:
        db.close()

def get_root_domain(url):
    parsed = urlparse(url)
    domain = parsed.netloc 
    root_domain = get_sld(domain) if domain else get_sld(url)
    return root_domain
# === Global shared objects (created once at startup) ===
app = FastAPI()
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Track active crawls to avoid duplicates
active_crawls = set()


@app.post("/api/save-page-data")
async def save_page_data(request: Request):
    data = await request.json()  # expects {'url':'','content':''}
    print('[API] Received data:', data)
    url = data.get('url')
    content = html_content(data.get('content'))
    root_domain = get_root_domain(url)
    print ('[url from api]:'+root_domain)
    # Check if root domain is already in the database
    db: Session = SessionLocal()
    try:
        # Match the root domain exactly with the stored root domains in the database
        db_result = db.query(PageData).filter(PageData.url.ilike(f"%{root_domain}%")).first()
        if db_result:
            db_URL = db_result.url.strip().lower()
            print(f'[url from db]: {db_URL}')
            if root_domain.strip().lower() == db_URL:
                logger.info(f"[ANALYSIS] Skipping analysis, root domain already in DB: {root_domain}")
                response = {
                    "url": db_result.url,
                    "classification": db_result.classification,
                    "risk_score": db_result.risk_score,
                    "reason": db_result.reason
                }

                return response
    finally:
        db.close()
    # Prevent duplicate analysis for the same root domain
    try:
        prompt = f'Analyze the following and only answer in the desired json format:\nURL: {url}'
        print(f"[ANALYSIS] Stage 1: Analyzing URL: {url}")
        result1 = analysis (prompt, url)
        if isinstance(result1, dict):
            result1['analyzed_url'] = url
        # If not safe, send to frontend and write to report
        if result1.get("classification") in ["scam", "suspicious"]:
            formated_response = format(url, result1)
            update_database(root_domain, result1)
            print('[API] Returning response to frontend:', formated_response)
            return formated_response
    finally:
        active_crawls.discard(root_domain)
    # Stage 2: run content analysis and crawl in parallel
    
    print(f"[ANALYSIS] Stage 2: Content analysis for URL: {url}")
    prompt2 = f'''{prompt}\ncontent(first 500 chars): {content}'''
    result = analysis(prompt2, url)
    # Send to frontend after content analysis (not crawl)
    update_database(root_domain, result)
    formated_response2 = format(url,result)
    print('[API] Returning response to frontend:', formated_response2)
    return formated_response2


# =========================
# Schemas
# =========================
class PageIn(BaseModel):
    url: str
    classification: str
    risk_score: int
    timestamp: str


class PageRow(BaseModel):
    id: int
    url: str
    classification: str | None = None
    risk_score: int | None = None
    timestamp: str
    size: int

    class Config:
        from_attributes = True


# =========================
# Routes
# =========================

#  Search by URL
@app.get("/api/page-data/search", response_model=list[PageRow])
def search_page_data(url: str, db: Session = Depends(get_db)):
    rows = db.query(PageData).filter(PageData.url.ilike(f"%{url}%")).all()
    return [PageRow(
        url=r.url,
        classification=r.classification,
        risk_score=r.risk_score,
    ) for r in rows]


# Add new if not exist, else edit (upsert)
@app.put("/api/page-data/upsert", response_model=PageRow)
def upsert_page_data(payload: PageIn, db: Session = Depends(get_db)):
    item = db.query(PageData).filter(PageData.url == payload.url).first()
    if item:
        logger.info(f"Updating existing URL: {payload.url}")
        item.classification = payload.classification
        item.risk_score = payload.risk_score
        item.evaluated = False
        item.timestamp = payload.timestamp
        db.commit()
        db.refresh(item)
    else:
        logger.info(f"Inserting new URL: {payload.url}")
        item = PageData(url=payload.url, timestamp=payload.timestamp,
                        classification=payload.classification, risk_score=payload.risk_score)
        db.add(item)
        db.commit()
        db.refresh(item)
    return PageRow(
        id=item.id,
        url=item.url,
        classification=item.classification,
        risk_score=item.risk_score,
        evaluated = item.evaluated,
        timestamp=item.timestamp,
        size=0
    )


@app.on_event("startup")
async def startup_event():
    """Start background processing when the app starts"""
    Base.metadata.create_all(bind=engine)  # Ensure the database schema matches the models
    logger.info("Database tables ensured.")

if __name__ == "__main__":
    # Run FastAPI/Uvicorn in the main thread
    uvicorn.run(app, host="0.0.0.0", port=8000)