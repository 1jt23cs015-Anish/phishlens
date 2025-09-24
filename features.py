# features.py
"""
Feature extraction for phishing detection.
Includes URL-based features + WHOIS (domain age) + DNS resolution info.
"""

import re
import socket
import time
from urllib.parse import urlparse
from datetime import datetime
import whois  # python-whois
import dns.resolver  # dnspython

def safe_whois(domain, timeout=10):
    """Return dict with creation_date and expiration_date in datetime or None on failure."""
    try:
        # some whois servers can hang — set a timeout by running in separate thread is heavier,
        # but python-whois uses sockets and can take long; still attempt and catch exceptions.
        w = whois.whois(domain)
        # whois.whois may return lists — normalize
        def norm_date(d):
            if not d:
                return None
            if isinstance(d, list):
                d = d[0]
            if isinstance(d, datetime):
                return d
            # sometimes string
            try:
                return datetime.fromisoformat(str(d))
            except Exception:
                try:
                    return datetime.strptime(str(d), "%Y-%m-%d")
                except Exception:
                    return None
        return {
            "creation_date": norm_date(w.creation_date),
            "expiration_date": norm_date(w.expiration_date),
            "registrar": w.registrar if hasattr(w, "registrar") else None,
        }
    except Exception:
        return {"creation_date": None, "expiration_date": None, "registrar": None}

def dns_info(domain):
    """Return dict with resolved IP count, first IP, and whether domain resolves to private IP."""
    resolver = dns.resolver.Resolver()
    resolver.timeout = 3
    resolver.lifetime = 3
    try:
        answers = resolver.resolve(domain, "A")
        ips = [rdata.to_text() for rdata in answers]
    except Exception:
        # domain might not resolve
        ips = []
    first_ip = ips[0] if ips else None

    def is_private(ip):
        if not ip:
            return None
        try:
            parts = [int(x) for x in ip.split(".")]
            a,b,c,d = parts
            # basic private ranges
            if a == 10:
                return True
            if a == 172 and 16 <= b <= 31:
                return True
            if a == 192 and b == 168:
                return True
            return False
        except Exception:
            return False

    return {"ips": ips, "ip_count": len(ips), "first_ip": first_ip, "first_ip_private": is_private(first_ip)}

def count_specials(url):
    return len(re.findall(r'[^A-Za-z0-9]', url))

def extract_basic_url_features(url):
    parsed = urlparse(url if url.startswith(("http://","https://")) else "http://"+url)
    features = {}
    features['url_length'] = len(url)
    features['hostname_length'] = len(parsed.netloc)
    features['path_length'] = len(parsed.path or "")
    features['num_digits'] = sum(c.isdigit() for c in url)
    features['num_specials'] = count_specials(url)
    features['https'] = int(parsed.scheme == "https")
    features['num_subdomains'] = parsed.netloc.count('.')  # includes TLD dots
    features['has_at_symbol'] = int('@' in url)
    features['has_ip_in_domain'] = int(bool(re.search(r'//\d+\.\d+\.\d+\.\d+', url)) or bool(re.match(r'^\d+\.\d+\.\d+\.\d+$', parsed.netloc)))
    return features

def extract_features(url, compute_whois=True):
    """Return a flat feature vector (list) and a dict of feature names for debugging."""
    url = url.strip()
    parsed = urlparse(url if url.startswith(("http://","https://")) else "http://"+url)
    domain = parsed.netloc.lower().split(':')[0]

    basic = extract_basic_url_features(url)
    dns = dns_info(domain)
    who = {"creation_date": None, "expiration_date": None, "registrar": None}
    domain_age_days = None
    days_to_expire = None
    if compute_whois:
        who = safe_whois(domain)
        if who.get("creation_date"):
            domain_age_days = (datetime.utcnow() - who["creation_date"]).days
        if who.get("expiration_date"):
            days_to_expire = (who["expiration_date"] - datetime.utcnow()).days

    # Compose final feature dictionary
    feats = {
        **basic,
        "ip_count": dns["ip_count"],
        "first_ip_private": int(bool(dns["first_ip_private"])),
        "domain_age_days": domain_age_days if domain_age_days is not None else -1,
        "days_to_expire": days_to_expire if days_to_expire is not None else -1,
        "has_registrar": int(bool(who.get("registrar"))),
    }

    # Normalize to list; keep order stable
    names = ["url_length","hostname_length","path_length","num_digits","num_specials","https","num_subdomains",
             "has_at_symbol","has_ip_in_domain","ip_count","first_ip_private","domain_age_days","days_to_expire","has_registrar"]
    vector = [feats[n] for n in names]
    return vector, dict(zip(names, vector))
