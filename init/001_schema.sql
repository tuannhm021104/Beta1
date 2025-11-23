-- Ensure required extensions
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- Create page_data table matching the SQLAlchemy model
CREATE TABLE IF NOT EXISTS page_data (
    id SERIAL PRIMARY KEY,
    url VARCHAR(2048) NOT NULL,
    classification TEXT,
    risk_score INTEGER,
    reason TEXT,
    evaluated BOOLEAN DEFAULT FALSE,
    timestamp VARCHAR(64) NOT NULL
);

-- Guarantee uniqueness per URL to support upserts
CREATE UNIQUE INDEX IF NOT EXISTS page_data_url_unique ON page_data(url);
