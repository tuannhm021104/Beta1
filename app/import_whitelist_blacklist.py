# /app/import_whitelist_blacklist.py
import os
import sys
from datetime import datetime, timezone
from typing import List, Dict, Optional

import pandas as pd
from sqlalchemy import create_engine, Table, MetaData
from sqlalchemy.dialects.postgresql import insert as pg_insert

DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "postgresql+psycopg2://havina_user:SuperPass123@localhost:5432/havina_db",
)

engine = create_engine(DATABASE_URL, future=True)
meta = MetaData()
page_data = Table("page_data", meta, autoload_with=engine)

def _now_iso() -> str:
    # Chuẩn ISO UTC, khớp kiểu VARCHAR(64) trong bảng
    return datetime.now(timezone.utc).isoformat()

def read_urls_csv(path: str) -> pd.DataFrame:
    """
    Hỗ trợ các định dạng:
    1) Một cột: url
    2) Hai cột: url,label (hoặc url,anything)
    Có header hoặc không đều xử lý được.
    """
    try:
        df = pd.read_csv(path, dtype=str, keep_default_na=False, na_values=[])
    except Exception as e:
        print(f"Cannot read CSV {path}: {e}", file=sys.stderr)
        raise

    # Chuẩn tên cột
    cols = [c.strip().lower() for c in df.columns.tolist()]
    if len(cols) == 1:
        df.columns = ["url"]
        df["label"] = ""
    else:
        # Lấy 2 cột đầu: url, label (nếu có >2 cột)
        df = df.iloc[:, :2]
        df.columns = ["url", "label"]
    # Loại bỏ rỗng
    df["url"] = df["url"].astype(str).str.strip()
    df = df[df["url"] != ""]
    df = df.drop_duplicates(subset=["url"])
    return df[["url", "label"]]

def build_records(df: pd.DataFrame, classification: str, risk_score: float, reason: str = "") -> List[Dict]:
    """
    Tạo list[dict] ĐÚNG KEY:
      url, classification, risk_score, reason, timestamp
    """
    ts = _now_iso()
    out = []
    for url in df["url"].tolist():
        out.append(
            {
                "url": url,
                "classification": classification,
                "risk_score": risk_score,
                "reason": reason,
                "evaluated": True,
                "timestamp": ts,
            }
        )
    return out

def upsert_records(records: List[Dict]):
    """
    Upsert theo URL: nếu trùng URL thì cập nhật classification, risk_score, timestamp.
    Batch into chunks to avoid parameter limit.
    """
    if not records:
        return
    
    # Process in batches of 500 to avoid hitting parameter limits
    batch_size = 500
    for i in range(0, len(records), batch_size):
        batch = records[i:i + batch_size]
        stmt = pg_insert(page_data).values(batch)
        stmt = stmt.on_conflict_do_update(
            index_elements=[page_data.c.url],
            set_={
                "classification": stmt.excluded.classification,
                "risk_score": stmt.excluded.risk_score,
                "reason": stmt.excluded.reason,
                "timestamp": stmt.excluded.timestamp,
            },
        )
        with engine.begin() as conn:
            conn.execute(stmt)
        print(f"  Processed batch {i//batch_size + 1}: {len(batch)} records")

def import_files(whitelist_path: Optional[str], blacklist_path: Optional[str]):
    total_safe = total_scam = 0

    if whitelist_path and os.path.exists(whitelist_path):
        dfw = read_urls_csv(whitelist_path)
        recs = build_records(dfw, classification="safe", risk_score=0, reason="whitelisted")
        upsert_records(recs)
        total_safe = len(recs)
        print(f"[OK] Upsert whitelist (safe=0): {total_safe} rows")
    else:
        if whitelist_path:
            print(f"[WARN] Not found: {whitelist_path}")

    if blacklist_path and os.path.exists(blacklist_path):
        dfb = read_urls_csv(blacklist_path)
        recs = build_records(dfb, classification="scam", risk_score=90, reason="blacklisted")
        upsert_records(recs)
        total_scam = len(recs)
        print(f"[OK] Upsert blacklist (scam=90): {total_scam} rows")
    else:
        if blacklist_path:
            print(f"[WARN] Not found: {blacklist_path}")

    # Thống kê nhanh
    from sqlalchemy import text  # thêm dòng này ở đầu file

# ...
# --- thay thế đoạn trong import_files ---
    # Thống kê nhanh
    with engine.begin() as conn:
        res = conn.execute(
            text("SELECT classification, COUNT(*) FROM page_data GROUP BY classification ORDER BY classification")
        ).all()
    print("[SUMMARY] page_data by classification:")
    for row in res:
        label = row[0] if row[0] is not None else "<unclassified>"
        print(f"  {label:<12} {row[1]}")


if __name__ == "__main__":
    # Use local paths when running outside container
    import os.path
    wl = os.path.join(os.path.dirname(__file__), "WhiteList.csv")
    bl = os.path.join(os.path.dirname(__file__), "BlackList.csv")
    import_files(wl, bl)
