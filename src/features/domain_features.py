import re
import ipaddress
from urllib.parse import urlparse

KNOWN_SHORTENERS = {
    "bit.ly", "bitly.com", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "buff.ly",
    "is.gd", "v.gd", "cutt.ly", "rebrand.ly", "shorturl.at", "tiny.cc", "adf.ly",
    "rb.gy", "lnkd.in", "youtu.be", "amzn.to", "fb.me", "g.co", "aka.ms", "s.id",
    "clck.ru", "x.co", "short.io", "bl.ink", "t.ly", "dub.sh", "shrtco.de",
    "qr.ae", "mcaf.ee", "tr.im", "wp.me", "po.st", "urlz.fr", "tiny.one",
    "soo.gd", "surl.li", "u.to", "zpr.io", "t2m.io", "short.gy", "bc.vc",
    "ouo.io", "gestyy.com", "linktr.ee", "l.facebook.com", "l.instagram.com",
    "lm.facebook.com", "j.mp", "q.gs", "url.ie"
}

SUSPICIOUS_TLDS = {
    "xyz", "top", "club", "info", "cc", "pw", "work", "loan", "site", "online",
    "vip", "click", "rest", "buzz", "gq", "ml", "cf", "tk", "ga",
    "icu", "cfd", "sbs", "quest", "monster", "cam", "bar", "su", "ru", "ws",
    "bid", "win", "review", "stream", "trade", "download", "racing", "party", "date", "faith"
}

ABUSED_DYNAMIC_OR_FREE_HOSTS = (
    "duckdns.org", "000webhostapp.com", "weeblysite.com", "square.site",
    "ngrok-free.app", "ngrok.io", "trycloudflare.com", "no-ip.org", "ddns.net",
    "ydns.eu", "lima-city.de", "xsph.ru", "cf-ipfs.com", "dweb.link"
)

ABUSED_PAAS_HOSTING_SUFFIXES = (
    "firebaseapp.com", "web.app", "pages.dev", "workers.dev", "herokuapp.com",
    "surge.sh", "glitch.me", "replit.app", "blogspot.com", "wixsite.com",
    "weebly.com", "godaddysites.com", "vercel.app", "netlify.app", "onrender.com", "fly.dev"
)

def is_ip_address(hostname: str) -> bool:
    """Check if hostname is a raw IPv4 or IPv6 address."""
    if not hostname:
        return False
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        # Check for port suffix
        clean = hostname.split(":")[0]
        try:
            ipaddress.ip_address(clean)
            return True
        except ValueError:
            return False

def extract_domain_features(url: str) -> dict:
    """Extract domain-level structural and reputational indicators."""
    parsed = urlparse(url if "://" in url else f"http://{url}")
    hostname = (parsed.hostname or "").lower()
    
    # Check IP host
    ip_host = 1 if is_ip_address(hostname) else 0

    # Shortener check
    is_shortener = 1 if hostname in KNOWN_SHORTENERS else 0

    # Subdomain depth
    labels = hostname.split(".")
    num_subdomains = max(0, len(labels) - 2) if len(labels) >= 2 else 0

    # TLD analysis
    tld = labels[-1] if len(labels) >= 1 else ""
    is_suspicious_tld = 1 if tld in SUSPICIOUS_TLDS else 0

    # Embedded domain inside path (e.g. example.com/login/paypal.com)
    path = parsed.path.lower()
    embedded_domain = 1 if any(ext in path for ext in [".com", ".net", ".org", ".xyz", ".top"]) else 0

    # Abused dynamic DNS / free hosting checks
    is_abused_dynamic_host = 1 if any(hostname == d or hostname.endswith(f".{d}") for d in ABUSED_DYNAMIC_OR_FREE_HOSTS) else 0
    is_abused_paas_host = 1 if any(hostname == d or hostname.endswith(f".{d}") for d in ABUSED_PAAS_HOSTING_SUFFIXES) else 0

    return {
        "hostname_length": len(hostname),
        "is_ip_address": ip_host,
        "is_known_shortener": is_shortener,
        "num_subdomains": num_subdomains,
        "is_suspicious_tld": is_suspicious_tld,
        "has_embedded_domain_in_path": embedded_domain,
        "is_abused_dynamic_host": is_abused_dynamic_host,
        "is_abused_paas_host": is_abused_paas_host,
        "tld": tld,
        "hostname": hostname
    }
