from urllib.parse import urlparse, unquote
import difflib
import re

TLD_PROB = {
    'com': 0.95, 'org': 0.80, 'net': 0.75, 'edu': 0.90, 'gov': 0.98,
    'io': 0.60,  'co': 0.55,  'uk': 0.65,  'de': 0.70, 'au': 0.65,
    'ca': 0.65,  'fr': 0.65,  'jp': 0.60,  'in': 0.55, 'br': 0.50,
    'ru': 0.08,  'cn': 0.10,  'tk': 0.02,  'ml': 0.02, 'ga': 0.02,
    'cf': 0.02,  'gq': 0.02,  'xyz': 0.05, 'top': 0.05, 'info': 0.15,
    'biz': 0.20, 'club': 0.10, 'online': 0.10, 'site': 0.10,
}
KNOWN_LEGIT_DOMAINS = [
    'google.com', 'facebook.com', 'youtube.com', 'amazon.com', 'twitter.com',
    'instagram.com', 'linkedin.com', 'microsoft.com', 'apple.com', 'netflix.com',
    'paypal.com', 'ebay.com', 'yahoo.com', 'wikipedia.org', 'github.com',
    'reddit.com', 'stackoverflow.com', 'dropbox.com', 'office.com', 'live.com',
]

SUSPICIOUS_KEYWORDS = [
    'login', 'signin', 'sign-in', 'logon', 'log-in',
    'account', 'verify', 'verification', 'secure', 'security',
    'update', 'confirm', 'banking', 'bank', 'payment', 'pay',
    'password', 'credential', 'webscr', 'wallet', 'invoice',
    'support', 'helpdesk', 'service', 'auth', 'authenticate',
    'suspend', 'recover', 'unlock', 'restore',
]
FEATURE_NAMES = [
    'URLLength', 'DomainLength', 'NoOfSubDomain', 'URLSimilarityIndex',
    'CharContinuationRate', 'IsDomainIP', 'TLDLegitimateProb',
    'URLCharProb', 'IsHTTPS', 'NoOfLettersInURL', 'LetterRatioInURL',
    'NoOfDegitsInURL', 'DegitRatioInURL', 'NoOfEqualsInURL',
    'NoOfQMarkInURL', 'NoOfAmpersandInURL', 'SpacialCharRatioInURL',
    'NoOfURLRedirect',
    'HasObfuscation', 'ObfuscationRatio', 'NoOfHyphensInDomain',
    'HasSuspiciousKeyword', 'NoOfDotsInURL', 'HasAtSign',
    'PathLength', 'DomainInTopList',
]


def extract_features(url):
    if not url.strip().startswith(('http://', 'https://', 'ftp://')):
        url = 'http://' + url.strip()
    features = []
    parsed = urlparse(url)
    domain = parsed.netloc
    url_lower = url.lower()
    domain_lower = domain.lower()

    url_length = len(url)
    features.append(url_length)

    domain_length = len(domain)
    features.append(domain_length)

    parts = domain.split('.')
    no_of_subdomain = len(parts) - 2 if len(parts) > 2 else 0
    features.append(no_of_subdomain)
    bare_dom = domain_lower[4:] if domain_lower.startswith('www.') else domain_lower

    max_similarity = max(
        difflib.SequenceMatcher(None, bare_dom, legit).ratio()
        for legit in KNOWN_LEGIT_DOMAINS
    )
    features.append(max_similarity)

    max_count = current = 1
    for i in range(1, len(url)):
        if url[i] == url[i - 1]:
            current += 1
            max_count = max(max_count, current)
        else:
            current = 1
    char_continuation_rate = max_count / len(url)
    features.append(char_continuation_rate)

    is_ip = 1 if re.fullmatch(r'\d{1,3}(?:\.\d{1,3}){3}', domain) else 0
    features.append(is_ip)

    tld = parts[-1].lower() if parts else ''
    tld_legitimate_prob = TLD_PROB.get(tld, 0.10)
    features.append(tld_legitimate_prob)

    url_char_prob = sum(c.isalpha() for c in url) / len(url)
    features.append(url_char_prob)

    is_https = 1 if parsed.scheme == 'https' else 0
    features.append(is_https)

    no_of_letters = sum(c.isalpha() for c in url)
    features.append(no_of_letters)

    letter_ratio = no_of_letters / len(url)
    features.append(letter_ratio)

    no_of_digits = sum(c.isdigit() for c in url)
    features.append(no_of_digits)

    digit_ratio = no_of_digits / len(url)
    features.append(digit_ratio)

    no_of_equals = url.count('=')
    features.append(no_of_equals)

    no_of_qmark = url.count('?')
    features.append(no_of_qmark)

    no_of_amp = url.count('&')
    features.append(no_of_amp)

    special_chars = sum(not c.isalnum() for c in url)
    special_ratio = special_chars / len(url)
    features.append(special_ratio)

    no_of_redirect = url.count('//') - 1
    features.append(no_of_redirect)

    obfuscated_chars = re.findall(r'%[0-9A-Fa-f]{2}', url)
    features.append(1 if obfuscated_chars else 0)

    features.append(len(obfuscated_chars) * 3 / len(url))

    features.append(domain.count('-'))

    features.append(1 if any(kw in url.lower() for kw in SUSPICIOUS_KEYWORDS) else 0)

    features.append(url.count('.'))

    features.append(1 if '@' in url else 0)

    features.append(len(parsed.path))

    bare_dom2 = domain_lower[4:] if domain_lower.startswith('www.') else domain_lower
    features.append(1 if bare_dom2 in KNOWN_LEGIT_DOMAINS else 0)
    return features
