"""
MALAWI SECMON v3 — Threat Detection Platform Backend
FastAPI + AI-powered threat prediction, pattern analysis, response planning
"""

from fastapi import FastAPI, Query, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
import httpx
import asyncio
import re
import os
import json
import math
from datetime import datetime, timedelta
from collections import defaultdict, Counter
from typing import Optional
import hashlib

app = FastAPI(
    title="Malawi SECMON — Threat Detection Platform",
    description="AI-powered security monitoring, threat prediction, and response planning for Malawi",
    version="3.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── CONFIGURATION ─────────────────────────────────────────────────────────────
ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY", "")
ANTHROPIC_MODEL   = "claude-sonnet-4-20250514"

# Simple in-memory cache: {key: (timestamp, data)}
_cache: dict[str, tuple[float, any]] = {}
CACHE_TTL = 600  # 10 minutes for news, 30 min for predictions


def cache_get(key: str, ttl: int = CACHE_TTL):
    if key in _cache:
        ts, data = _cache[key]
        if datetime.utcnow().timestamp() - ts < ttl:
            return data
    return None


def cache_set(key: str, data):
    _cache[key] = (datetime.utcnow().timestamp(), data)


# ── RSS FEEDS ─────────────────────────────────────────────────────────────────
ALL_FEEDS = [
    ("NYASA TIMES",    "https://www.nyasatimes.com/feed/"),
    ("NATION ONLINE",  "https://mwnation.com/feed/"),
    ("MALAWI 24",      "https://malawi24.com/feed/"),
    ("MARAVI POST",    "https://www.maravipost.com/feed/"),
    ("FACE OF MALAWI", "https://www.faceofmalawi.com/feed/"),
    ("TIMES MW",       "https://times.mw/feed/"),
    ("ZODIAK ONLINE",  "https://www.zodiakmalawi.com/feed"),
    ("MARAVI EXPRESS", "https://maraviexpress.com/feed/"),
    ("MALAWI VOICE",   "https://malawivoice.com/feed/"),
]

SPORTS_FEEDS = [
    ("NYASA TIMES SPORTS",    "https://www.nyasatimes.com/category/sports/feed/"),
    ("MALAWI24 SPORTS",       "https://malawi24.com/category/sports/feed/"),
    ("FACE OF MALAWI SPORTS", "https://faceofmalawi.com/category/sports/feed/"),
]

FOOTBALL_FEEDS = [
    ("NYASA TIMES FOOTBALL", "https://www.nyasatimes.com/category/sports/football/feed/"),
    ("MALAWI24 FOOTBALL",    "https://malawi24.com/category/sports/football/feed/"),
]

# ── COMPREHENSIVE DISTRICT MAP ────────────────────────────────────────────────
DISTRICT_MAP: dict[str, dict] = {
    # Major cities
    "lilongwe":       {"lat": -13.9626, "lng": 33.7741, "region": "Central", "pop": 1080000},
    "blantyre":       {"lat": -15.7861, "lng": 35.0058, "region": "Southern", "pop": 900000},
    "zomba":          {"lat": -15.3833, "lng": 35.3167, "region": "Southern", "pop": 195000},
    "mzuzu":          {"lat": -11.4659, "lng": 34.0207, "region": "Northern", "pop": 220000},
    # Central Region
    "kasungu":        {"lat": -13.0333, "lng": 33.4833, "region": "Central",  "pop": 180000},
    "dedza":          {"lat": -14.3667, "lng": 34.3333, "region": "Central",  "pop": 170000},
    "dowa":           {"lat": -13.6547, "lng": 33.9375, "region": "Central",  "pop": 160000},
    "ntcheu":         {"lat": -14.8167, "lng": 34.6333, "region": "Central",  "pop": 140000},
    "salima":         {"lat": -13.7833, "lng": 34.4333, "region": "Central",  "pop": 130000},
    "nkhotakota":     {"lat": -12.9237, "lng": 34.2960, "region": "Central",  "pop": 120000},
    "mchinji":        {"lat": -13.8000, "lng": 32.9000, "region": "Central",  "pop": 110000},
    "ntchisi":        {"lat": -13.3000, "lng": 33.6333, "region": "Central",  "pop": 90000},
    "lilongwe rural": {"lat": -14.0000, "lng": 33.5000, "region": "Central",  "pop": 600000},
    # Northern Region
    "mzimba":         {"lat": -11.9000, "lng": 33.6000, "region": "Northern", "pop": 200000},
    "rumphi":         {"lat": -11.0167, "lng": 33.8667, "region": "Northern", "pop": 110000},
    "karonga":        {"lat":  -9.9333, "lng": 33.9333, "region": "Northern", "pop": 90000},
    "chitipa":        {"lat":  -9.7017, "lng": 33.2686, "region": "Northern", "pop": 70000},
    "nkhata bay":     {"lat": -11.6000, "lng": 34.3000, "region": "Northern", "pop": 80000},
    "likoma":         {"lat": -12.0667, "lng": 34.7333, "region": "Northern", "pop": 10000},
    # Southern Region
    "balaka":         {"lat": -14.9833, "lng": 34.9667, "region": "Southern", "pop": 160000},
    "machinga":       {"lat": -14.9667, "lng": 35.5167, "region": "Southern", "pop": 180000},
    "mangochi":       {"lat": -14.4789, "lng": 35.2636, "region": "Southern", "pop": 200000},
    "mulanje":        {"lat": -16.0333, "lng": 35.5000, "region": "Southern", "pop": 200000},
    "phalombe":       {"lat": -15.8000, "lng": 35.6500, "region": "Southern", "pop": 110000},
    "thyolo":         {"lat": -16.0667, "lng": 35.1333, "region": "Southern", "pop": 170000},
    "chiradzulu":     {"lat": -15.6667, "lng": 35.1500, "region": "Southern", "pop": 140000},
    "chikwawa":       {"lat": -16.0333, "lng": 34.8000, "region": "Southern", "pop": 180000},
    "nsanje":         {"lat": -16.9167, "lng": 35.2667, "region": "Southern", "pop": 110000},
    "mwanza":         {"lat": -15.6167, "lng": 34.5167, "region": "Southern", "pop": 80000},
    "neno":           {"lat": -15.3833, "lng": 34.6667, "region": "Southern", "pop": 70000},
    "blantyre rural": {"lat": -15.9000, "lng": 34.9500, "region": "Southern", "pop": 300000},
    # Sub-areas & common references
    "area 25":        {"lat": -14.0100, "lng": 33.8000, "region": "Central",  "pop": 200000},
    "area 18":        {"lat": -13.9400, "lng": 33.7500, "region": "Central",  "pop": 100000},
    "area 49":        {"lat": -14.0600, "lng": 33.8200, "region": "Central",  "pop": 80000},
    "msundwe":        {"lat": -13.9500, "lng": 33.5000, "region": "Central",  "pop": 30000},
    "mchinji border": {"lat": -13.8100, "lng": 32.8900, "region": "Central",  "pop": 15000},
    "songwe border":  {"lat": -9.7000,  "lng": 33.2500, "region": "Northern", "pop": 10000},
    "marka":          {"lat": -14.0000, "lng": 33.8500, "region": "Central",  "pop": 40000},
    "limbe":          {"lat": -15.8333, "lng": 35.0500, "region": "Southern", "pop": 200000},
    "luchenza":       {"lat": -16.0167, "lng": 35.3000, "region": "Southern", "pop": 30000},
    "monkey bay":     {"lat": -14.0833, "lng": 34.9167, "region": "Southern", "pop": 20000},
    "cape maclear":   {"lat": -14.0333, "lng": 34.8333, "region": "Southern", "pop": 5000},
}

# Build a sorted list: longer names first for greedy matching
_SORTED_DISTRICTS = sorted(DISTRICT_MAP.keys(), key=len, reverse=True)

# ── KEYWORD TAXONOMY ──────────────────────────────────────────────────────────
CRIME_KEYWORDS = re.compile(
    r'\b(murder|killed|kill|dead|bodies|body|robbery|robbed|theft|stolen|arrested|arrest|'
    r'assault|attack|attacked|shot|stabbed|stab|rape|raped|kidnap|abduct|missing person|'
    r'armed|gun|firearm|weapon|machete|axe|burnt|arson|fire|bomb|explosion|'
    r'mob justice|vigilante|gang|criminal|suspect|warrant|crackdown|'
    r'witchcraft|albino|human trafficking|smuggling|drugs|narcotics|'
    r'hijack|carjack|break-in|burglary|vandal)\b',
    re.IGNORECASE
)

DISASTER_KEYWORDS = re.compile(
    r'\b(flood|flooding|flooded|drought|cyclone|storm|heavy rain|rain|mudslide|landslide|'
    r'earthquake|lightning|famine|hunger|cholera|outbreak|epidemic|disease|malaria|'
    r'heatwave|locust|animal attack|crocodile|hippo|elephant|human wildlife)\b',
    re.IGNORECASE
)

POLITICAL_KEYWORDS = re.compile(
    r'\b(election|protest|parliament|government|minister|president|political|party|vote|'
    r'mcp|utm|dpp|pp|acb|corruption|bribery|nepotism|police brutality|'
    r'demonstration|strike|labour|workers|riot|unrest|curfew|state of emergency|'
    r'human rights|constitution|court ruling|fraud|embezzlement|tender)\b',
    re.IGNORECASE
)

SECURITY_KEYWORDS = re.compile(
    r'\b(murder|killed|kill|dead|bodies|body|robbery|robbed|theft|stolen|arrested|arrest|'
    r'assault|attack|attacked|violence|shot|stabbed|stab|rape|raped|kidnap|abduct|missing|'
    r'armed|gun|weapon|machete|burnt|arson|fire|bomb|explosion|flood|cyclone|storm|disaster|'
    r'protest|riot|unrest|gang|criminal|police|court|sentenced|jailed|prison|remand|suspect|'
    r'crackdown|witchcraft|mob|vigilante|corrupt|abuse|fraud|warrant|outbreak|epidemic)\b',
    re.IGNORECASE
)

# Weighted severity scoring
SEVERITY_WEIGHTS = {
    # Critical events
    "murder":      10, "killed":    10, "dead":      8, "bodies":   8, "body":     6,
    "bomb":        10, "explosion": 10, "rape":      9, "raped":    9, "kidnap":   9,
    "abduct":       9, "arson":     8,  "shot":      8, "stabbed":  8,
    # High severity
    "robbery":      7, "robbed":    7,  "armed":     7, "gun":      6, "firearm":  6,
    "assault":      6, "attack":    6,  "attacked":  6, "violence": 6, "arrested": 5,
    "crackdown":    5, "warrant":   5,  "jailed":    5, "sentenced":5,
    # Disaster severity
    "flood":        7, "flooding":  7,  "cyclone":   9, "cholera":  7, "outbreak": 7,
    "epidemic":     8, "drought":   6,  "famine":    8, "mudslide": 8,
    # Political severity
    "protest":      5, "riot":      7,  "unrest":    6, "strike":   5, "curfew":   8,
    "state of emergency": 10, "fraud": 5, "corrupt": 5,
    # Lower severity
    "theft":        4, "stolen":    4,  "missing":   5, "fraud":    4,
}

INCIDENT_TYPES = {
    "armed_robbery":       re.compile(r'\b(robbery|robbed|armed rob|gunpoint|hold.?up|hijack|carjack)\b', re.I),
    "murder":              re.compile(r'\b(murder|killed|kill|dead|bodies|body|homicide|manslaughter)\b', re.I),
    "assault":             re.compile(r'\b(assault|attack|beat|stab|slash|machete|axe)\b', re.I),
    "sexual_violence":     re.compile(r'\b(rape|raped|sexual|molest|defile|defilement)\b', re.I),
    "kidnapping":          re.compile(r'\b(kidnap|abduct|missing person|trafficking)\b', re.I),
    "mob_justice":         re.compile(r'\b(mob|vigilante|lynched|necklace|burnt alive|crowd beat)\b', re.I),
    "civil_unrest":        re.compile(r'\b(protest|riot|unrest|demonstration|strike|barricade)\b', re.I),
    "political_violence":  re.compile(r'\b(political|party|election|campaign|MCP|UTM|DPP|PP)\b', re.I),
    "corruption":          re.compile(r'\b(corrupt|bribe|fraud|embezzle|tender|nepotism|ACB)\b', re.I),
    "flood":               re.compile(r'\b(flood|flooding|flooded|overflow|inundat)\b', re.I),
    "disease_outbreak":    re.compile(r'\b(cholera|outbreak|epidemic|disease|malaria|typhoid)\b', re.I),
    "disaster":            re.compile(r'\b(cyclone|storm|drought|famine|hunger|mudslide|landslide|lightning)\b', re.I),
    "wildlife_conflict":   re.compile(r'\b(crocodile|hippo|elephant|lion|hyena|human wildlife)\b', re.I),
    "drug_crime":          re.compile(r'\b(drugs|narcotics|cannabis|heroin|trafficking|smuggling)\b', re.I),
    "witchcraft":          re.compile(r'\b(witchcraft|wizard|witch|magic|albino|ritualist)\b', re.I),
    "property_crime":      re.compile(r'\b(theft|stolen|burglary|break.?in|vandal|arson|fire)\b', re.I),
    "border_security":     re.compile(r'\b(border|smuggl|immigrat|illegal crossing|MRA|immigration)\b', re.I),
}


# ── CORE UTILITY FUNCTIONS ───────────────────────────────────────────────────
def geocode(text: str) -> dict:
    """Multi-pass geocoding: greedy longest-match on district names."""
    t = text.lower()
    for name in _SORTED_DISTRICTS:
        if name in t:
            d = DISTRICT_MAP[name]
            return {
                "district": name.title(),
                "lat": d["lat"],
                "lng": d["lng"],
                "region": d["region"],
                "pop": d["pop"],
            }
    # Default to Lilongwe
    d = DISTRICT_MAP["lilongwe"]
    return {"district": "Lilongwe", "lat": d["lat"], "lng": d["lng"],
            "region": "Central", "pop": d["pop"]}


def compute_severity_score(text: str) -> tuple[str, int]:
    """
    Returns (severity_label, numeric_score).
    Scans text for weighted keywords and sums them.
    """
    t = text.lower()
    score = 0
    matched = []
    for kw, weight in SEVERITY_WEIGHTS.items():
        if kw in t:
            score += weight
            matched.append(kw)
    # Hard overrides for extreme events
    if re.search(r'\b(bomb|explosion|cyclone|state of emergency|mass murder|genocide)\b', t, re.I):
        score = max(score, 80)
    label = (
        "critical"  if score >= 20 else
        "high"      if score >= 10 else
        "elevated"  if score >= 5  else
        "low"
    )
    return label, score


def guess_category(text: str) -> str:
    t = text.lower()
    scores = {
        "disaster":  len(DISASTER_KEYWORDS.findall(t)),
        "crime":     len(CRIME_KEYWORDS.findall(t)),
        "political": len(POLITICAL_KEYWORDS.findall(t)),
    }
    top = max(scores, key=scores.get)
    if scores[top] == 0:
        return "general"
    if re.search(r'football|soccer|sports|team|match|goal|league|flames|bullets|wanderers|silver', t):
        return "sports"
    return top


def guess_incident_type(text: str) -> str:
    t = text.lower()
    for itype, pattern in INCIDENT_TYPES.items():
        if pattern.search(t):
            return itype
    return "general_security"


def deduplicate(articles: list[dict]) -> list[dict]:
    """Remove duplicates by comparing normalised title prefixes."""
    seen = set()
    out = []
    for a in articles:
        key = re.sub(r'\W+', '', a.get("title", "").lower())[:60]
        if key not in seen:
            seen.add(key)
            out.append(a)
    return out


def stable_id(title: str, source: str) -> str:
    """Deterministic short ID for an article."""
    raw = f"{title[:60]}{source}"
    return hashlib.md5(raw.encode()).hexdigest()[:10]


# ── RSS FETCHER ───────────────────────────────────────────────────────────────
async def fetch_rss(client: httpx.AsyncClient, source: str, feed_url: str, limit: int = 15) -> list:
    # Try rss2json (structured JSON)
    try:
        r = await client.get(
            f"https://api.rss2json.com/v1/api.json?rss_url={feed_url}&count={limit}",
            timeout=10
        )
        d = r.json()
        if d.get("status") == "ok" and d.get("items"):
            return _parse_rss2json(d["items"], source)
    except Exception:
        pass

    # Fallback: allorigins proxy + regex XML parse
    try:
        r = await client.get(
            f"https://api.allorigins.win/get?url={feed_url}",
            timeout=12
        )
        xml = r.json().get("contents", "")
        if xml and "<" in xml:
            return _parse_xml(xml, source, limit)
    except Exception:
        pass

    return []


def _parse_rss2json(items: list, source: str) -> list:
    out = []
    for item in items:
        title = item.get("title", "").strip()
        if not title:
            continue
        desc = re.sub(r'<[^>]+>', '', item.get("description", ""))[:400].strip()
        combined = f"{title} {desc}"
        category = guess_category(combined)
        severity, score = compute_severity_score(combined)
        geo = geocode(combined)
        out.append({
            "id":          stable_id(title, source),
            "title":       title,
            "source":      source,
            "link":        item.get("link", "#"),
            "published":   item.get("pubDate", datetime.utcnow().isoformat()),
            "description": desc,
            "category":    category,
            "severity":    severity,
            "severity_score": score,
            "district":    geo["district"],
            "region":      geo["region"],
            "lat":         geo["lat"],
            "lng":         geo["lng"],
            "incident_type": guess_incident_type(combined),
        })
    return out


def _parse_xml(xml: str, source: str, limit: int) -> list:
    out = []
    for m in list(re.finditer(r'<item>(.*?)</item>', xml, re.DOTALL))[:limit]:
        block = m.group(1)
        title_m = re.search(r'<title[^>]*>(.*?)</title>', block, re.DOTALL)
        link_m  = re.search(r'<link[^>]*>(.*?)</link>',  block, re.DOTALL)
        date_m  = re.search(r'<pubDate[^>]*>(.*?)</pubDate>', block, re.DOTALL)
        desc_m  = re.search(r'<description[^>]*>(.*?)</description>', block, re.DOTALL)
        title = re.sub(r'<[^>]+>|<!\[CDATA\[|\]\]>', '', title_m.group(1) if title_m else "").strip()
        if not title:
            continue
        desc  = re.sub(r'<[^>]+>|<!\[CDATA\[|\]\]>', '', desc_m.group(1)  if desc_m  else "")[:400].strip()
        combined = f"{title} {desc}"
        category = guess_category(combined)
        severity, score = compute_severity_score(combined)
        geo = geocode(combined)
        out.append({
            "id":          stable_id(title, source),
            "title":       title,
            "source":      source,
            "link":        (link_m.group(1) if link_m else "#").strip(),
            "published":   (date_m.group(1) if date_m else datetime.utcnow().isoformat()).strip(),
            "description": desc,
            "category":    category,
            "severity":    severity,
            "severity_score": score,
            "district":    geo["district"],
            "region":      geo["region"],
            "lat":         geo["lat"],
            "lng":         geo["lng"],
            "incident_type": guess_incident_type(combined),
        })
    return out


# ── THREAT ANALYSIS ENGINE ───────────────────────────────────────────────────
def compute_district_risk(articles: list[dict]) -> dict[str, dict]:
    """
    For each district, compute:
    - raw_score: weighted sum of severity scores
    - incident_count: number of articles
    - risk_index: 0–100 normalised score
    - dominant_type: most common incident type
    - trend: 'rising' | 'stable' | 'falling' based on recency weighting
    """
    districts: dict[str, dict] = defaultdict(lambda: {
        "raw_score": 0, "incident_count": 0, "types": Counter(),
        "recent_score": 0, "older_score": 0,
        "region": "Unknown", "pop": 0,
    })

    now = datetime.utcnow()
    for a in articles:
        d = a.get("district", "Lilongwe").lower()
        score = a.get("severity_score", 0)
        geo   = DISTRICT_MAP.get(d, DISTRICT_MAP["lilongwe"])

        districts[d]["raw_score"]      += score
        districts[d]["incident_count"] += 1
        districts[d]["types"][a.get("incident_type", "general")] += 1
        districts[d]["region"] = geo["region"]
        districts[d]["pop"]    = geo["pop"]

        # Recency: last 24h = recent, older = baseline
        try:
            pub = datetime.fromisoformat(a.get("published", "")[:19])
        except Exception:
            pub = now - timedelta(hours=48)
        age_h = (now - pub).total_seconds() / 3600
        if age_h <= 24:
            districts[d]["recent_score"] += score
        else:
            districts[d]["older_score"]  += score

    if not districts:
        return {}

    max_score = max(v["raw_score"] for v in districts.values()) or 1

    result = {}
    for name, v in districts.items():
        risk_index = min(100, round(v["raw_score"] / max_score * 100))
        dominant   = v["types"].most_common(1)[0][0] if v["types"] else "unknown"

        # Trend: compare recent 24h vs older; normalise by count
        r = v["recent_score"]
        o = v["older_score"] / 2 if v["older_score"] else 0  # normalise: recent window is half
        if r > o * 1.25:
            trend = "rising"
        elif r < o * 0.75:
            trend = "falling"
        else:
            trend = "stable"

        result[name] = {
            "district":       name.title(),
            "region":         v["region"],
            "population":     v["pop"],
            "risk_index":     risk_index,
            "raw_score":      v["raw_score"],
            "incident_count": v["incident_count"],
            "dominant_type":  dominant,
            "trend":          trend,
            "lat":            DISTRICT_MAP.get(name, DISTRICT_MAP["lilongwe"])["lat"],
            "lng":            DISTRICT_MAP.get(name, DISTRICT_MAP["lilongwe"])["lng"],
        }

    return result


def compute_national_stats(articles: list[dict], district_risk: dict) -> dict:
    """Aggregate national-level threat statistics."""
    sev_counter = Counter(a.get("severity") for a in articles)
    cat_counter = Counter(a.get("category") for a in articles)
    type_counter= Counter(a.get("incident_type") for a in articles)
    region_counter = Counter(d.get("region") for d in district_risk.values())

    # Compute threat probability (0–100)
    n  = len(articles) or 1
    crit = sev_counter.get("critical", 0)
    high = sev_counter.get("high", 0)
    elev = sev_counter.get("elevated", 0)

    threat_prob = min(95, round(
        (crit * 15 + high * 8 + elev * 4) / n * 10
        + crit * 4
        + (1 if sev_counter.get("critical", 0) > 2 else 0) * 10
    ))

    # Overall threat level
    if threat_prob >= 70 or crit >= 5:
        overall_level = "CRITICAL"
    elif threat_prob >= 45 or crit >= 2:
        overall_level = "HIGH"
    elif threat_prob >= 25 or high >= 3:
        overall_level = "ELEVATED"
    else:
        overall_level = "MODERATE"

    # Top hotspot district
    sorted_districts = sorted(district_risk.items(), key=lambda x: x[1]["risk_index"], reverse=True)
    hotspot = sorted_districts[0][1] if sorted_districts else {}

    # Regional distribution
    regional_risk = {}
    for region in ["Central", "Northern", "Southern"]:
        region_districts = [v for v in district_risk.values() if v["region"] == region]
        if region_districts:
            avg = round(sum(d["risk_index"] for d in region_districts) / len(region_districts))
            regional_risk[region] = avg

    return {
        "total_incidents":   len(articles),
        "severity_breakdown": dict(sev_counter),
        "category_breakdown": dict(cat_counter),
        "top_incident_types": type_counter.most_common(5),
        "threat_probability": threat_prob,
        "overall_threat_level": overall_level,
        "hotspot_district": hotspot,
        "regional_risk": regional_risk,
        "rising_districts": [
            v for v in district_risk.values()
            if v["trend"] == "rising" and v["risk_index"] > 20
        ],
        "source_count": len(set(a.get("source") for a in articles)),
    }


def detect_patterns(articles: list[dict]) -> list[dict]:
    """
    Detect threat patterns: clusters of similar events, geographic spread,
    temporal acceleration.
    """
    patterns = []

    # 1. Multi-district same-type clustering
    type_districts: dict[str, set] = defaultdict(set)
    for a in articles:
        itype = a.get("incident_type", "")
        dist  = a.get("district", "")
        if itype and dist and a.get("severity") in ("critical", "high"):
            type_districts[itype].add(dist)

    for itype, dists in type_districts.items():
        if len(dists) >= 3:
            patterns.append({
                "pattern_type":  "geographic_spread",
                "description":   f"{itype.replace('_',' ').title()} incidents spanning {len(dists)} districts",
                "districts":     list(dists),
                "severity":      "high",
                "confidence":    min(90, 40 + len(dists) * 10),
            })

    # 2. Temporal acceleration: many critical events in short window
    now = datetime.utcnow()
    recent_critical = [
        a for a in articles
        if a.get("severity") in ("critical", "high")
        and _hours_ago(a.get("published", ""), now) <= 24
    ]
    if len(recent_critical) >= 5:
        patterns.append({
            "pattern_type": "temporal_acceleration",
            "description":  f"{len(recent_critical)} high-severity events within last 24 hours — possible surge",
            "districts":    list(set(a["district"] for a in recent_critical)),
            "severity":     "critical",
            "confidence":   75,
        })

    # 3. Lilongwe / urban concentration
    urban_incidents = [a for a in articles if a.get("district") in ("Lilongwe", "Blantyre", "Mzuzu", "Zomba")]
    if len(urban_incidents) >= 4:
        patterns.append({
            "pattern_type": "urban_concentration",
            "description":  f"High incident concentration in urban centres ({len(urban_incidents)} events)",
            "districts":    ["Lilongwe", "Blantyre", "Mzuzu", "Zomba"],
            "severity":     "elevated",
            "confidence":   65,
        })

    # 4. Disaster + disease co-occurrence (flood → cholera signal)
    disaster_arts = [a for a in articles if a.get("category") == "disaster"]
    disease_arts  = [a for a in articles if a.get("incident_type") == "disease_outbreak"]
    if disaster_arts and disease_arts:
        patterns.append({
            "pattern_type": "compound_disaster_health",
            "description":  "Active disaster events co-occurring with disease outbreak signals — cascading risk",
            "districts":    list(set([a["district"] for a in disaster_arts + disease_arts])),
            "severity":     "high",
            "confidence":   80,
        })

    return patterns


def _hours_ago(pub_str: str, now: datetime) -> float:
    try:
        pub = datetime.fromisoformat(pub_str[:19])
        return (now - pub).total_seconds() / 3600
    except Exception:
        return 999


def build_prediction(articles: list[dict], district_risk: dict, stats: dict) -> dict:
    """
    Rule-based 24/48/72h threat prediction derived from current signals.
    Augments the AI call with structured pre-computed data.
    """
    now = datetime.utcnow()

    # Rising districts
    rising = [v for v in district_risk.values() if v["trend"] == "rising"]
    stable = [v for v in district_risk.values() if v["trend"] == "stable" and v["risk_index"] > 40]
    top_rising = sorted(rising, key=lambda x: x["risk_index"], reverse=True)[:3]

    # Seasonal factors (Malawi: rainy season Nov–Apr, dry May–Oct)
    month = now.month
    rainy_season = month in (11, 12, 1, 2, 3, 4)
    harvest_season = month in (4, 5, 6)  # often elevated food security / theft

    flood_risk = any(
        a.get("incident_type") == "flood" or "flood" in a.get("title", "").lower()
        for a in articles
    )
    disease_risk = any(a.get("incident_type") == "disease_outbreak" for a in articles)
    political_risk = stats["category_breakdown"].get("political", 0) >= 3

    # 24h prediction
    predictions_24h = []
    if top_rising:
        predictions_24h.append(f"Continued escalation expected in {', '.join(d['district'] for d in top_rising[:2])}")
    if flood_risk and rainy_season:
        predictions_24h.append("Ongoing flood risk in low-lying districts; Shire River basin watch active")
    if disease_risk:
        predictions_24h.append("Disease cluster may expand — contact tracing and hygiene interventions critical")
    if political_risk:
        predictions_24h.append("Political tension may produce further demonstrations or clashes")
    if not predictions_24h:
        predictions_24h.append("No major escalation forecast; routine monitoring sufficient")

    # 72h outlook
    outlook_72h = (
        "Situation likely to worsen if rising-trend districts receive no intervention. "
        if rising else
        "Situation appears stable; standard security posture adequate. "
    )
    if rainy_season:
        outlook_72h += "Rainy season amplifies disaster risk — pre-position relief supplies."
    if harvest_season:
        outlook_72h += "Harvest period correlates historically with livestock theft and rural conflict."

    return {
        "generated_at":       now.isoformat() + "Z",
        "threat_probability_24h": stats["threat_probability"],
        "overall_level":      stats["overall_threat_level"],
        "hotspot_district":   stats.get("hotspot_district", {}).get("district", "Unknown"),
        "rising_districts":   [d["district"] for d in top_rising],
        "predictions_24h":    predictions_24h,
        "outlook_72h":        outlook_72h,
        "seasonal_factors": {
            "rainy_season":    rainy_season,
            "harvest_season":  harvest_season,
            "flood_elevated":  flood_risk,
            "disease_risk":    disease_risk,
            "political_risk":  political_risk,
        },
        "patterns":           detect_patterns(articles),
    }


# ── AI RESPONSE GENERATOR (calls Claude) ────────────────────────────────────
async def ai_generate_response(prompt: str, system: str = None, max_tokens: int = 1200) -> str:
    """Call Claude API for response generation."""
    if not ANTHROPIC_API_KEY:
        return ""
    headers = {
        "x-api-key":         ANTHROPIC_API_KEY,
        "anthropic-version": "2023-06-01",
        "content-type":      "application/json",
    }
    body = {
        "model":      ANTHROPIC_MODEL,
        "max_tokens": max_tokens,
        "messages":   [{"role": "user", "content": prompt}],
    }
    if system:
        body["system"] = system

    try:
        async with httpx.AsyncClient(timeout=30) as client:
            r = await client.post("https://api.anthropic.com/v1/messages", headers=headers, json=body)
            data = r.json()
            return data.get("content", [{}])[0].get("text", "")
    except Exception as e:
        return f"[AI unavailable: {e}]"


# ── ENDPOINTS: NEWS ───────────────────────────────────────────────────────────
@app.get("/")
def home():
    return {
        "api":     "Malawi SECMON Threat Detection Platform",
        "version": "3.0",
        "status":  "Running",
        "endpoints": {
            "GET /news/all":              "All news — enriched with severity + geocoding",
            "GET /news/security":         "Security/crime/disaster filtered news",
            "GET /news/incidents":        "Structured threat incidents with GPS coords",
            "GET /news/sports":           "Sports news",
            "GET /news/football":         "Football news",
            "GET /news/search?q=":        "Full-text search",
            "GET /news/team/{name}":      "Team-specific news",
            "GET /analysis/district-risk":"Per-district risk index with trends",
            "GET /analysis/predict":      "AI + rule-based threat prediction",
            "GET /analysis/patterns":     "Detected threat patterns",
            "GET /analysis/national":     "National threat overview + statistics",
            "POST /analysis/incident":    "AI response plan for a specific incident",
            "POST /analysis/full":        "Full AI national security assessment",
        }
    }


async def _get_all_news() -> list[dict]:
    cached = cache_get("all_news")
    if cached:
        return cached
    async with httpx.AsyncClient() as client:
        tasks = [fetch_rss(client, src, url) for src, url in ALL_FEEDS]
        results = await asyncio.gather(*tasks, return_exceptions=True)
    articles = []
    for r in results:
        if isinstance(r, list):
            articles.extend(r)
    articles = deduplicate(articles)
    articles.sort(key=lambda x: x.get("published", ""), reverse=True)
    cache_set("all_news", articles)
    return articles


@app.get("/news/all")
async def all_news():
    articles = await _get_all_news()
    return {
        "total":      len(articles),
        "sources":    len(ALL_FEEDS),
        "fetched_at": datetime.utcnow().isoformat() + "Z",
        "articles":   articles,
    }


@app.get("/news/security")
async def security_news():
    articles = await _get_all_news()
    filtered = [
        a for a in articles
        if (SECURITY_KEYWORDS.search(a["title"] + " " + a.get("description", ""))
            or a["category"] in ("crime", "disaster", "political"))
    ]
    return {
        "total":      len(filtered),
        "fetched_at": datetime.utcnow().isoformat() + "Z",
        "articles":   filtered,
    }


@app.get("/news/incidents")
async def security_incidents():
    """
    Structured threat incidents for the SECMON map.
    Full severity scoring, geocoding, incident typing.
    """
    sec = await security_news()
    incidents = []
    for a in sec["articles"]:
        incidents.append({
            "id":           a.get("id", stable_id(a["title"], a["source"])),
            "title":        a["title"][:140],
            "description":  a.get("description", "")[:500],
            "district":     a.get("district", "Lilongwe"),
            "region":       a.get("region", "Central"),
            "lat":          a.get("lat", -13.9626),
            "lng":          a.get("lng", 33.7741),
            "date":         a.get("published", "")[:10],
            "published":    a.get("published", ""),
            "severity":     a.get("severity", "low"),
            "severity_score": a.get("severity_score", 0),
            "source":       a["source"],
            "url":          a.get("link", "#"),
            "category":     a.get("category", "general"),
            "incident_type":a.get("incident_type", "general_security"),
            "verified":     False,
        })
    return {
        "total":      len(incidents),
        "fetched_at": datetime.utcnow().isoformat() + "Z",
        "incidents":  incidents,
    }


@app.get("/news/sports")
async def sports_news():
    async with httpx.AsyncClient() as client:
        tasks = [fetch_rss(client, src, url, 10) for src, url in SPORTS_FEEDS]
        results = await asyncio.gather(*tasks, return_exceptions=True)
    articles = []
    for r in results:
        if isinstance(r, list):
            articles.extend(r)
    articles = deduplicate(articles)
    articles.sort(key=lambda x: x.get("published", ""), reverse=True)
    return {"category": "Sports", "total": len(articles), "articles": articles}


@app.get("/news/football")
async def football_news():
    async with httpx.AsyncClient() as client:
        tasks = [fetch_rss(client, src, url, 12) for src, url in FOOTBALL_FEEDS]
        results = await asyncio.gather(*tasks, return_exceptions=True)
    articles = []
    for r in results:
        if isinstance(r, list):
            articles.extend(r)
    sports = await sports_news()
    for a in sports["articles"]:
        if re.search(r'football|soccer', a["title"], re.I):
            articles.append(a)
    articles = deduplicate(articles)
    articles.sort(key=lambda x: x.get("published", ""), reverse=True)
    return {"category": "Football/Soccer", "total": len(articles), "articles": articles[:20]}


@app.get("/news/team/{team_name}")
async def team_news(team_name: str):
    TEAMS = {
        "wanderers":   "Mighty Wanderers",
        "bullets":     "Nyasa Big Bullets",
        "silver":      "Silver Strikers",
        "flames":      "Malawi Flames",
        "civo":        "Civo United",
        "moyale":      "Moyale Barracks",
        "blue eagles": "Blue Eagles",
        "eagles":      "Blue Eagles",
    }
    full_name = TEAMS.get(team_name.lower(), team_name)
    sports = await sports_news()
    results = [
        a for a in sports["articles"]
        if team_name.lower() in a["title"].lower() or full_name.lower() in a["title"].lower()
    ]
    return {"team": full_name, "total": len(results), "articles": results}


@app.get("/news/search")
async def search_news(q: str = Query(..., min_length=2)):
    articles = await _get_all_news()
    q_lower = q.lower()
    results = [
        a for a in articles
        if q_lower in a["title"].lower() or q_lower in a.get("description", "").lower()
    ]
    return {"search_term": q, "results_count": len(results), "articles": results}


# ── ENDPOINTS: ANALYSIS ───────────────────────────────────────────────────────
@app.get("/analysis/district-risk")
async def district_risk_endpoint():
    """Per-district risk index, incident counts, trends, dominant threat type."""
    cached = cache_get("district_risk", ttl=300)
    if cached:
        return cached
    articles = await _get_all_news()
    security_articles = [
        a for a in articles
        if a["category"] in ("crime", "disaster", "political")
        or SECURITY_KEYWORDS.search(a["title"] + " " + a.get("description", ""))
    ]
    risk = compute_district_risk(security_articles)
    sorted_risk = dict(sorted(risk.items(), key=lambda x: x[1]["risk_index"], reverse=True))
    result = {
        "generated_at":  datetime.utcnow().isoformat() + "Z",
        "district_count": len(risk),
        "districts":     sorted_risk,
    }
    cache_set("district_risk", result)
    return result


@app.get("/analysis/patterns")
async def patterns_endpoint():
    """Detected cross-district threat patterns and clusters."""
    articles = await _get_all_news()
    security_articles = [
        a for a in articles
        if a["category"] in ("crime", "disaster", "political")
    ]
    patterns = detect_patterns(security_articles)
    return {
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "patterns":     patterns,
        "count":        len(patterns),
    }


@app.get("/analysis/national")
async def national_analysis():
    """National threat overview with statistics and regional breakdown."""
    cached = cache_get("national", ttl=300)
    if cached:
        return cached
    articles = await _get_all_news()
    security_articles = [
        a for a in articles
        if a["category"] in ("crime", "disaster", "political")
        or SECURITY_KEYWORDS.search(a["title"] + " " + a.get("description", ""))
    ]
    risk = compute_district_risk(security_articles)
    stats = compute_national_stats(security_articles, risk)
    result = {
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "stats":        stats,
    }
    cache_set("national", result)
    return result


@app.get("/analysis/predict")
async def predict_endpoint():
    """
    Full threat prediction: rule-based + AI narrative overlay.
    Returns structured 24h/72h predictions, pattern signals, seasonal context.
    """
    cached = cache_get("prediction", ttl=1800)  # 30-min cache for predictions
    if cached:
        return cached

    articles = await _get_all_news()
    security_articles = [
        a for a in articles
        if a["category"] in ("crime", "disaster", "political")
        or SECURITY_KEYWORDS.search(a["title"] + " " + a.get("description", ""))
    ]
    risk   = compute_district_risk(security_articles)
    stats  = compute_national_stats(security_articles, risk)
    pred   = build_prediction(security_articles, risk, stats)

    # AI narrative (only if API key available)
    ai_narrative = ""
    if ANTHROPIC_API_KEY and security_articles:
        top_incidents = security_articles[:8]
        incident_summary = "\n".join([
            f"- [{a['severity'].upper()}] {a['title']} ({a['district']}, {a['date'][:10]})"
            for a in top_incidents
        ])
        top_districts = list(risk.items())[:5]
        district_summary = ", ".join([
            f"{v['district']} (risk {v['risk_index']}/100, {v['trend']})"
            for k, v in top_districts
        ])

        prompt = f"""You are SECMON, Malawi's national AI threat detection platform.

CURRENT INTELLIGENCE SUMMARY:
- Total security incidents: {len(security_articles)}
- Threat probability (24h): {stats['threat_probability']}%
- Overall threat level: {stats['overall_threat_level']}
- Hotspot district: {stats.get('hotspot_district', {}).get('district', 'Unknown')}

TOP INCIDENTS:
{incident_summary}

HIGH-RISK DISTRICTS: {district_summary}

DETECTED PATTERNS: {len(pred['patterns'])} patterns flagged.

Provide a concise threat intelligence briefing in JSON (no markdown):
{{
  "executive_summary": "3-sentence intelligence picture for senior officials",
  "primary_threat_vector": "The single most concerning threat trend right now",
  "escalation_risk": "What could cause rapid escalation in the next 48 hours",
  "recommended_posture": "NORMAL|HEIGHTENED|HIGH READINESS|EMERGENCY",
  "top_interventions": ["Most impactful intervention 1", "Intervention 2", "Intervention 3"],
  "confidence_assessment": "Note on data reliability and coverage gaps"
}}"""

        raw = await ai_generate_response(prompt, max_tokens=900)
        try:
            ai_narrative = json.loads(raw.replace("```json", "").replace("```", "").strip())
        except Exception:
            ai_narrative = {"raw": raw}

    result = {
        "generated_at":      datetime.utcnow().isoformat() + "Z",
        "rule_based":        pred,
        "statistics":        stats,
        "ai_assessment":     ai_narrative,
        "district_risk_top": dict(list(sorted(
            risk.items(), key=lambda x: x[1]["risk_index"], reverse=True
        )[:10]),
        ),
    }
    cache_set("prediction", result)
    return result


@app.post("/analysis/incident")
async def analyze_incident(incident: dict):
    """
    AI-powered response plan for a single incident.
    Body: {title, description, district, severity, category, incident_type, date, source}
    """
    if not ANTHROPIC_API_KEY:
        return JSONResponse(status_code=503, content={"error": "AI engine not configured"})

    title    = incident.get("title", "Unknown incident")
    district = incident.get("district", "Unknown")
    severity = incident.get("severity", "unknown")
    category = incident.get("category", "unknown")
    itype    = incident.get("incident_type", "unknown")
    desc     = incident.get("description", "No further details.")
    date     = incident.get("date", "")
    source   = incident.get("source", "")

    # Get district risk context
    district_lower = district.lower()
    dist_info = DISTRICT_MAP.get(district_lower, {})
    region    = dist_info.get("region", "Unknown")

    prompt = f"""You are SECMON, Malawi's national AI threat detection system. Analyze this security incident and generate a structured response plan.

INCIDENT DETAILS:
- Title: {title}
- District: {district} ({region} Region)
- Severity: {severity.upper()}
- Category: {category.upper()}
- Type: {itype.replace('_', ' ').title()}
- Date: {date}
- Source: {source}
- Description: {desc}

Respond ONLY with valid JSON (no markdown, no backticks):
{{
  "threat_assessment": "2-3 sentences: what is happening, why it is significant, immediate risks",
  "prediction_24h": "What is likely to happen in the next 24 hours",
  "prediction_72h": "Outlook for the next 72 hours",
  "risk_factors": ["Key risk factor 1", "Risk factor 2", "Risk factor 3"],
  "immediate_actions": ["Action to take within the hour", "Action 2"],
  "short_term_actions": ["Action within 24h", "Action 2", "Action 3"],
  "relief_plan": ["Relief/support measure 1", "Measure 2", "Measure 3"],
  "coordinating_agencies": ["Agency 1", "Agency 2", "Agency 3"],
  "communications": "Recommended public communication approach",
  "alert_level": "CRITICAL|HIGH|ELEVATED|MODERATE",
  "confidence": 75
}}"""

    raw = await ai_generate_response(prompt, max_tokens=1200)
    try:
        analysis = json.loads(raw.replace("```json", "").replace("```", "").strip())
    except Exception:
        analysis = {"raw_response": raw, "error": "Could not parse structured response"}

    return {
        "incident":  incident,
        "analysis":  analysis,
        "generated_at": datetime.utcnow().isoformat() + "Z",
    }


@app.post("/analysis/full")
async def full_national_assessment():
    """
    Comprehensive national AI security assessment.
    Aggregates all current incidents, district risk, patterns, and produces
    a full intelligence briefing with response recommendations.
    """
    if not ANTHROPIC_API_KEY:
        return JSONResponse(status_code=503, content={"error": "AI engine not configured"})

    articles = await _get_all_news()
    security_articles = [
        a for a in articles
        if a["category"] in ("crime", "disaster", "political")
        or SECURITY_KEYWORDS.search(a["title"] + " " + a.get("description", ""))
    ]

    risk   = compute_district_risk(security_articles)
    stats  = compute_national_stats(security_articles, risk)
    pred   = build_prediction(security_articles, risk, stats)
    patterns = detect_patterns(security_articles)

    top_critical = [a for a in security_articles if a["severity"] == "critical"][:6]
    top_districts = list(risk.items())[:6]

    prompt = f"""You are SECMON, Malawi's national AI threat detection and response platform. Produce a full national security intelligence brief.

SITUATION REPORT:
- Security incidents analysed: {len(security_articles)} from {stats['source_count']} sources
- Threat probability (24h): {stats['threat_probability']}%
- Overall threat level: {stats['overall_threat_level']}
- Critical incidents: {stats['severity_breakdown'].get('critical', 0)}
- High incidents: {stats['severity_breakdown'].get('high', 0)}

TOP CRITICAL INCIDENTS:
{chr(10).join([f"  [{i+1}] {a['district']}: {a['title']}" for i, a in enumerate(top_critical)])}

HIGHEST RISK DISTRICTS:
{chr(10).join([f"  - {v['district']} ({v['region']}): risk {v['risk_index']}/100, trend {v['trend']}, dominant threat: {v['dominant_type']}" for k, v in top_districts])}

THREAT PATTERNS DETECTED: {len(patterns)}
{chr(10).join([f"  - {p['pattern_type']}: {p['description']}" for p in patterns])}

SEASONAL CONTEXT: {'Rainy season active — elevated flood/disease risk.' if pred['seasonal_factors']['rainy_season'] else 'Dry season.'} {'Harvest period — elevated food security and rural crime risk.' if pred['seasonal_factors']['harvest_season'] else ''}

Produce a comprehensive national intelligence brief in JSON (no markdown):
{{
  "classification": "UNCLASSIFIED // FOR OFFICIAL USE",
  "executive_summary": "4-5 sentence overview of the national security picture",
  "primary_threats": [
    {{"threat": "Threat 1 name", "assessment": "2-sentence assessment", "districts": ["District1"], "trend": "rising|stable|falling"}},
    {{"threat": "Threat 2 name", "assessment": "2-sentence assessment", "districts": ["District1"], "trend": "rising|stable|falling"}}
  ],
  "emerging_patterns": "Analysis of cross-district patterns and what they indicate",
  "forecast_24h": "Detailed 24-hour forecast",
  "forecast_72h": "72-hour outlook",
  "national_response_priorities": [
    {{"priority": 1, "action": "Most critical national action", "agency": "Lead agency", "timeline": "Immediate/24h/72h"}},
    {{"priority": 2, "action": "Action 2", "agency": "Agency", "timeline": "..."}},
    {{"priority": 3, "action": "Action 3", "agency": "Agency", "timeline": "..."}},
    {{"priority": 4, "action": "Action 4", "agency": "Agency", "timeline": "..."}}
  ],
  "resource_deployment": ["Specific resource allocation recommendation 1", "Recommendation 2", "Recommendation 3"],
  "public_communications": "Recommended public messaging approach",
  "watch_areas": ["District or area requiring special monitoring 1", "Area 2", "Area 3"],
  "recommended_posture": "NORMAL|HEIGHTENED|HIGH READINESS|EMERGENCY",
  "confidence_level": 80,
  "data_gaps": "Any notable intelligence gaps or limitations"
}}"""

    raw = await ai_generate_response(prompt, max_tokens=2000)
    try:
        brief = json.loads(raw.replace("```json", "").replace("```", "").strip())
    except Exception:
        brief = {"raw_response": raw}

    return {
        "generated_at":   datetime.utcnow().isoformat() + "Z",
        "brief":          brief,
        "statistics":     stats,
        "prediction":     pred,
        "district_risk":  dict(list(risk.items())[:15]),
        "patterns":       patterns,
    }


# ── INDIVIDUAL SOURCE ENDPOINTS ──────────────────────────────────────────────
@app.get("/news/nyasatimes")
async def nyasatimes_news():
    async with httpx.AsyncClient() as client:
        items = await fetch_rss(client, "NYASA TIMES", "https://www.nyasatimes.com/feed/", 15)
    return {"source": "Nyasa Times", "total": len(items), "articles": items}


@app.get("/news/malawi24")
async def malawi24_news():
    async with httpx.AsyncClient() as client:
        items = await fetch_rss(client, "MALAWI 24", "https://malawi24.com/feed/", 15)
    return {"source": "Malawi24", "total": len(items), "articles": items}


@app.get("/news/faceofmalawi")
async def faceofmalawi_news():
    async with httpx.AsyncClient() as client:
        items = await fetch_rss(client, "FACE OF MALAWI", "https://www.faceofmalawi.com/feed/", 15)
    return {"source": "Face of Malawi", "total": len(items), "articles": items}


# ── ENTRYPOINT ────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000, reload=False)
