-- CyberShield — Supabase (Postgres) schema
-- Run this in the Supabase SQL editor (Project > SQL Editor > New query).
-- This mirrors the SQLite schema in server/db.py + server/campaign_intel.py
-- so scan history/campaigns survive Vercel serverless deployments.
-- NOTE: the FastAPI code currently uses SQLite (server/db.py). To activate
-- Postgres, point DATABASE_URL at the Supabase connection string and migrate
-- db.py/campaign_intel.py queries — see ARCHITECTURE.md "Persistent database".

create table if not exists scans (
  id text primary key,
  input text,
  scam_probability integer,
  risk_score integer,
  risk_level text,
  categories text,
  reasons text,
  patterns text,
  url_findings text,
  threat_intel_status text,
  scan_status text,
  ai_provider text,
  ai_model text,
  highlights text,
  confidence text,
  behavior_signals text,
  threat_casefile text,
  manipulation_map text,
  impact_forecast text,
  created_at text,
  analysis_mode text
);

create table if not exists reports (
  id text primary key,
  url text,
  source text,
  notes text,
  created_at text
);

create table if not exists campaigns (
  campaign_id text primary key,
  category text not null,
  first_seen text not null,
  last_seen text not null,
  scan_count integer not null default 1,
  shared_indicators text not null default '[]',
  common_tactics text not null default '[]',
  similarity_evidence text not null default '[]',
  confidence real not null default 0.5,
  associated_threats text not null default '[]',
  seed_text text not null default '',
  created_at text not null
);

create index if not exists idx_scans_created_at on scans (created_at desc);
create index if not exists idx_scans_risk_level on scans (risk_level);
