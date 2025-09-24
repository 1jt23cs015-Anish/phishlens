import pickle
from urllib.parse import urlparse
import re
import whois
from datetime import datetime
from Levenshtein import distance
import ipaddress
import requests

# Load trained ML model
with open("phish_model.pkl", "rb") as f:
    model = pickle.load(f)

# Suspicious keywords in messages
PHISHING_KEYWORDS = [
    "click", "verify", "login", "update", "bank", "free", "account", "urgent", "winner"
]

# Top known domains for lookalike detection
KNOWN_DOMAINS = [
    "youtube.com", "google.com", "paypal.com", "facebook.com", "twitter.com", "amazon.com"
]

# PhishTank API URL & Key
PHISHTANK_API_KEY = "YOUR_API_KEY"  # Replace with your key
PHISHTANK_CHECK_URL = "http://checkurl.phishtank.com/checkurl/"

def extract_features(url):
    parsed = urlparse(url)
    return [
        len(url),
        len(parsed.netloc),
        sum(c.isdigit() for c in url),
        len(re.findall(r'[@?=&%]', url)),
        int(url.startswith("https")),
        parsed.netloc.count('.')
    ]

def get_domain_age(url):
    try:
        domain = urlparse(url).netloc
        info = whois.whois(domain)
        creation_date = info.creation_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
        if not creation_date:
            return -1
        age_days = (datetime.now() - creation_date).days
        return age_days
    except:
        return -1

def is_similar_domain(url):
    domain = urlparse(url).netloc
    for kd in KNOWN_DOMAINS:
        if distance(domain, kd) <= 3:  # stronger sensitivity
            return True
    return False

def has_ip_address(url):
    domain = urlparse(url).netloc
    try:
        ipaddress.ip_address(domain)
        return True
    except:
        return False

def check_phishtank(url):
    try:
        params = {"url": url, "format": "json", "app_key": PHISHTANK_API_KEY}
        response = requests.get(PHISHTANK_CHECK_URL, params=params, timeout=5)
        if response.status_code == 200:
            data = response.json()
            if data.get("results", {}).get("in_database") and data["results"].get("valid"):
                return True
        return False
    except:
        return False

def check_url(url, message_text=None):
    score = 0

    # ML prediction
    features = [extract_features(url)]
    prediction = model.predict(features)[0]
    if prediction == 1:
        score += 3

    # NLP suspicious keywords
    if message_text:
        text = message_text.lower()
        if any(word in text for word in PHISHING_KEYWORDS):
            score += 2

    # Domain age
    age_days = get_domain_age(url)
    if age_days != -1 and age_days < 180:
        score += 2

    # Lookalike domain
    if is_similar_domain(url):
        score += 2

    # IP instead of domain
    if has_ip_address(url):
        score += 2

    # Special chars or long URL
    specials = len(re.findall(r'[@?=&%]', url))
    if specials > 5 or len(url) > 75:
        score += 1

    # PhishTank check
    if check_phishtank(url):
        score += 5  # very strong signal

    # Final decision
    if score >= 3:
        return "Not Safe 🚨"
    else:
        return "Legitimate ✅"
