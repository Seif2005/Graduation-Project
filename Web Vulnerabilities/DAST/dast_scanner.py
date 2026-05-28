"""Dynamic Application Security Testing (DAST) scanner for fuzzing web application endpoints."""

import argparse
import json
import logging
import os
import re
import sys
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from fnmatch import fnmatch
from typing import List, Dict, Optional, Tuple
from urllib.parse import urljoin

import requests

from endpoint import Endpoint
import getapi

# Logger setup
logger = logging.getLogger("dynamic_scan")


def setup_logging(results_file: str, verbose: bool = False):
    """Sets up file and console loggers."""
    level = logging.DEBUG if verbose else logging.INFO
    logger.setLevel(level)

    formatter = logging.Formatter('%(message)s')

    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(level)
    console_handler.setFormatter(formatter)
    logger.addHandler(console_handler)

    file_handler = logging.FileHandler(results_file, mode='w', encoding='utf-8')
    file_handler.setLevel(logging.INFO)
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)


# Represents a discovered vulnerability finding
@dataclass
class Finding:
    """Dataclass storing details about a detected vulnerability."""
    vuln_type: str
    confidence: str        # "High", "Medium", "Low"
    method: str
    path: str
    parameter: str
    payload: str
    evidence: str
    response_status: int = 0


# Fuzzing payloads categorized by vulnerability type
PAYLOADS = {
    "SQLi": [
        "' OR '1'='1",
        "' OR 1=1--",
        "\" OR \"1\"=\"1",
        "admin' --",
        "'; SLEEP(1)--",
        "1' WAITFOR DELAY '0:0:1'--",
        "1; SELECT pg_sleep(1)--",
        "' OR '1' IN (SELECT @@version)--"
    ],
    "XSS": [
        "<script>console.log('XSS')</script>",
        "<img src=x onerror=console.log(1)>",
        "\" autofocus onfocus=console.log(1)>",
        "'-console.log(1)-'",
        "\"><svg/onload=console.log(1)>",
        "javascript:console.log(1)//",
        "<iframe src=\"javascript:console.log(1)\">",
        "<iframe srcdoc=\"<img src=x onerror=console.log(1)>\">",
        "<iframe onload=console.log(1)>",
        "\"><iframe src=\"javascript:console.log(1)\">",
        "<iframe src=\"data:text/html,<script>console.log(1)</script>\">",
        "<iframe src=\"data:text/html;base64,PHNjcmlwdD5jb25zb2xlLmxvZygxKTwvc2NyaXB0Pg==\">"
    ],
    "IDOR": [
        "1", "2", "9999",
        "0", "-1",
        "admin", "testuser",
        "00000000-0000-0000-0000-000000000000"
    ],
    "SSRF": [
        "http://localhost",
        "http://127.0.0.1",
        "http://[::1]",
        "http://169.254.169.254/latest/meta-data/",
        "file:///etc/passwd",
        "dict://127.0.0.1:11211/stat"
    ],
    "Buffer_Overflow": [
        "A" * 100,
        "A" * 1000,
        "A" * 5000,
        "A" * 10000
    ]
}

# Known database error indicators to detect SQL injection
SQL_ERROR_SIGNATURES = [
    "syntax error", "mysql", "mysql fetch", "mysqld",
    "ora-", "oracle", "sqlite3", "pg_query", "pg_exec",
    "sqlstate", "unclosed quotation", "microsoft ole db",
    "odbc", "error 1064", "error 1045",
    "syntax error at or near", "unterminated string",
    "sql command not properly ended", "division by zero",
    "invalid input syntax", "pdo exception", "pdoexception",
    "hibernate", "jdbc", "sqlexception", "activerecord",
    "sequel::databaseerror", "knex", "typeorm", "prisma"
]


# Adjusts request delays based on server response status codes
class AdaptiveThrottle:
    """Adaptive rate limiter that backs off when encountering server overload."""

    def __init__(self, base_delay: float = 0.1, min_delay: float = 0.05,
                 max_delay: float = 5.0):
        self.delay = base_delay
        self.min_delay = min_delay
        self.max_delay = max_delay
        self.consecutive_ok = 0

    def wait(self):
        time.sleep(self.delay)

    def record(self, status_code: int):
        if status_code in (429, 503):
            self.delay = min(self.delay * 2, self.max_delay)
            self.consecutive_ok = 0
            logger.debug(f"    [throttle] Backing off → {self.delay:.2f}s delay")
        else:
            self.consecutive_ok += 1
            if self.consecutive_ok >= 5:
                self.delay = max(self.delay * 0.75, self.min_delay)
                self.consecutive_ok = 0


# Validates presence of safety HTTP headers
def check_security_headers(response) -> List[str]:
    """Checks for standard missing security headers."""
    expected = [
        "Content-Security-Policy",
        "X-Frame-Options",
        "X-Content-Type-Options",
        "Strict-Transport-Security"
    ]
    return [h for h in expected if h not in response.headers]


# Helper to perform HTTP requests
def make_request(session, method: str, url: str,
                 query_params: dict = None, json_body: dict = None,
                 timeout: int = 5):
    """Executes requests safely within a specified timeout limit."""
    try:
        start = time.time()
        method = method.upper()

        if method in ('GET', 'DELETE', 'HEAD', 'OPTIONS'):
            resp = session.request(method, url, params=query_params, timeout=timeout)
        else:
            resp = session.request(method, url, params=query_params,
                                   json=json_body, timeout=timeout)

        return resp, time.time() - start
    except requests.exceptions.Timeout:
        return None, float(timeout)
    except requests.exceptions.RequestException:
        return None, 0.0


# Core logic to detect SQL Injection
def detect_sqli(response, payload: str, elapsed: float,
                baseline_resp) -> List[Tuple[str, str]]:
    """Analyzes responses for SQL error messages or Boolean behavior."""
    results = []
    if response is None:
        return results

    resp_lower = response.text.lower()
    baseline_lower = baseline_resp.text.lower() if baseline_resp else ""

    # Match error signatures
    for sig in SQL_ERROR_SIGNATURES:
        if sig in resp_lower and sig not in baseline_lower:
            results.append(("High",
                            f'SQL error signature "{sig}" found in response'))
            break

    # Check response length difference for blind SQLi
    if baseline_resp and not results:
        tautologies = ["OR '1'='1", "OR 1=1", 'OR "1"="1']
        if any(t in payload for t in tautologies):
            bl = len(baseline_resp.text)
            rl = len(response.text)
            if bl > 0 and abs(rl - bl) > bl * 0.2:
                results.append(("Medium",
                                f'Response length changed '
                                f'({bl} → {rl}) with tautology payload'))

    return results


# Core logic to detect Cross-Site Scripting
def detect_xss(response, payload: str,
               baseline_resp) -> List[Tuple[str, str]]:
    """Checks response body reflection relative to its Content-Type."""
    results = []
    if response is None:
        return results

    if payload not in response.text:
        return results

    # Exclude payloads that existed in clean run
    if baseline_resp and payload in baseline_resp.text:
        return results

    content_type = response.headers.get("Content-Type", "")

    if "text/html" in content_type:
        results.append(("High",
                        f'Payload reflected in HTML response '
                        f'(Content-Type: {content_type})'))
    elif "application/json" in content_type or "text/plain" in content_type:
        results.append(("Low",
                        f'Payload echoed in non-HTML context '
                        f'({content_type}) — lower risk'))
    else:
        results.append(("Medium",
                        f'Payload reflected '
                        f'(Content-Type: {content_type or "unknown"})'))

    return results


def _deep_get(obj, key: str):
    """Finds a key's value inside nested structures."""
    if isinstance(obj, dict):
        if key in obj:
            return obj[key]
        for v in obj.values():
            result = _deep_get(v, key)
            if result is not None:
                return result
    elif isinstance(obj, list):
        for item in obj:
            result = _deep_get(item, key)
            if result is not None:
                return result
    return None


# Core logic to detect Insecure Direct Object References
def detect_idor(response, payload: str, baseline_resp,
                session_user_info: dict = None) -> List[Tuple[str, str]]:
    """Compares baseline vs fuzzed data responses to check authorization."""
    results = []
    if response is None:
        return results

    # Detect access bypass
    if (baseline_resp
            and baseline_resp.status_code in (401, 403)
            and response.status_code == 200):
        body = response.text.strip()
        if len(body) > 2:  # Not just "{}" or "[]"
            results.append(("High",
                            f'Access granted (200) with payload "{payload}" '
                            f'where baseline returned {baseline_resp.status_code}'))
        return results

    # Detect differing private information leak
    if (response.status_code == 200
            and baseline_resp
            and baseline_resp.status_code == 200):
        if response.text == baseline_resp.text:
            return results  # Same content indicates no IDOR

        if len(response.text.strip()) <= 2:
            return results  # No data leaked

        try:
            resp_json = response.json()
            baseline_json = baseline_resp.json()

            user_fields = ['id', 'userId', 'user_id', 'email',
                           'username', 'name', 'owner']
            for fname in user_fields:
                resp_val = _deep_get(resp_json, fname)
                base_val = _deep_get(baseline_json, fname)
                if resp_val and base_val and str(resp_val) != str(base_val):
                    results.append(("High",
                                    f'Different user data: {fname} changed '
                                    f'from "{base_val}" to "{resp_val}"'))
                    return results

            # General differences indicate potential IDOR
            if resp_json != baseline_json:
                results.append(("Medium",
                                f'Response data differs from baseline with '
                                f'payload "{payload}" (possible IDOR)'))
        except (json.JSONDecodeError, ValueError):
            if len(response.text) != len(baseline_resp.text):
                results.append(("Low",
                                f'Response differs from baseline with '
                                f'payload "{payload}" (needs manual review)'))

    return results


# Core logic to detect Server-Side Request Forgery
def detect_ssrf(response, payload: str,
                baseline_resp) -> List[Tuple[str, str]]:
    """Inspects response strings for typical local or cloud metadata clues."""
    results = []
    if response is None:
        return results

    resp_text = response.text
    baseline_text = baseline_resp.text if baseline_resp else ""

    indicators = [
        ("instance-id",    "High",   "AWS metadata response detected"),
        ("ami-id",         "High",   "AWS metadata response detected"),
        ("root:x:",        "High",   "Local file (/etc/passwd) content leaked"),
        ("root:*:",        "High",   "Local file content leaked"),
        ("[boot loader]",  "High",   "Local file (boot.ini) content leaked"),
        ("169.254.169.254","Medium", "Cloud metadata IP reflected in response"),
    ]

    for indicator, confidence, evidence in indicators:
        if indicator in resp_text and indicator not in baseline_text:
            results.append((confidence,
                            f'{evidence} — indicator: "{indicator}"'))

    # Check for atypical body size expansions
    if (baseline_resp
            and response.status_code == 200
            and "localhost" in payload.lower()
            and len(resp_text) > len(baseline_text) * 2
            and len(baseline_text) > 0):
        results.append(("Low",
                        'Response significantly larger than baseline '
                        'with internal URL payload (manual review needed)'))

    return results


# Core logic to detect Buffer Overflow
def detect_buffer_overflow(response, payload: str, baseline_resp,
                           baseline_status: int) -> List[Tuple[str, str]]:
    """Checks if massive payloads trigger unhandled backend crashes."""
    results = []

    if response is None:
        if baseline_status is not None and baseline_status < 500:
            results.append(("Medium",
                            f'Request failed with {len(payload)}-byte payload '
                            f'(baseline was {baseline_status})'))
        return results

    if baseline_status is not None and baseline_status < 500 and response.status_code >= 500:
        results.append(("Medium",
                        f'Server error (HTTP {response.status_code}) with '
                        f'{len(payload)}-byte payload — baseline was {baseline_status}'))
    elif baseline_status is None and response.status_code >= 500:
        results.append(("Low",
                        f'Server error (HTTP {response.status_code}) with '
                        f'{len(payload)}-byte payload (no baseline for comparison)'))

    return results


# Extracts dotted paths in config dictionaries
def _extract_nested(data, path: str):
    """Traverses dict keys using dots."""
    parts = path.split('.')
    current = data
    for part in parts:
        if isinstance(current, dict):
            current = current.get(part)
        else:
            return None
    return current


# Performs signup and login sequences to obtain authorization credentials
def attempt_auth(session, base_url: str, auth_endpoints: List[Endpoint],
                 config: dict) -> dict:
    """Establishes an authorized target session."""
    session_user_info = {}

    # Parse pre-configured authentication file details
    if config.get('auth_config_file'):
        try:
            with open(config['auth_config_file'], 'r') as f:
                auth_cfg = json.load(f)

            if 'signup_path' in auth_cfg and 'signup_body' in auth_cfg:
                url = urljoin(base_url, auth_cfg['signup_path'])
                resp = session.post(url, json=auth_cfg['signup_body'], timeout=5)
                if resp.status_code in (200, 201):
                    logger.info("    [+] Signup successful via auth config")
                    try:
                        session_user_info = resp.json().get('data', {})
                    except Exception:
                        pass

            if 'login_path' in auth_cfg and 'login_body' in auth_cfg:
                url = urljoin(base_url, auth_cfg['login_path'])
                resp = session.post(url, json=auth_cfg['login_body'], timeout=5)
                if resp.status_code == 200:
                    data = resp.json()
                    token_path = auth_cfg.get('token_path', 'token')
                    token = _extract_nested(data, token_path)
                    if token:
                        session.headers.update({'Authorization': f'Bearer {token}'})
                        logger.info("    [+] Login successful, Bearer token set")
        except Exception as e:
            logger.warning(f"    [-] Auth config failed: {e}")
        return session_user_info

    # Perform automated generic signups
    email = config.get('auth_email') or f"scanner_{int(time.time())}@example.com"
    password = config.get('auth_password') or 'ScannerPass123!'

    for ep in auth_endpoints:
        if ep.method.upper() != 'POST':
            continue

        signup_url = urljoin(base_url, ep.path)
        signup_body = {}

        # Construct registration payloads
        body_fields = ep.body_params if ep.body_params else ['email', 'password']
        for param in body_fields:
            pl = param.lower()
            if any(k in pl for k in ('email', 'username', 'user')):
                signup_body[param] = email
            elif any(k in pl for k in ('repeat', 'confirm')):
                signup_body[param] = password
            elif 'password' in pl or 'pass' in pl:
                signup_body[param] = password

        if not signup_body:
            signup_body = {'email': email, 'password': password}

        try:
            resp = session.post(signup_url, json=signup_body, timeout=5)
            if resp.status_code not in (200, 201):
                logger.debug(f"    [-] Signup at {ep.path} → {resp.status_code}")
                continue

            logger.info(f"    [+] Account created at {ep.path}")
            try:
                resp_data = resp.json()
                session_user_info = resp_data.get('data', resp_data)
                token = (_extract_nested(resp_data, 'token')
                         or _extract_nested(resp_data, 'authentication.token')
                         or _extract_nested(resp_data, 'access_token'))
                if token:
                    session.headers.update({'Authorization': f'Bearer {token}'})
                    logger.info("    [+] Bearer token acquired from signup")
                    return session_user_info
            except Exception:
                pass

            # Attempt to login using typical endpoints
            login_paths = ['/rest/user/login', '/api/login', '/auth/login',
                           '/login', '/api/auth/login', '/api/sessions']
            for lpath in login_paths:
                try:
                    lurl = urljoin(base_url, lpath)
                    lr = session.post(lurl,
                                      json={'email': email, 'password': password},
                                      timeout=5)
                    if lr.status_code == 200:
                        ld = lr.json()
                        token = (_extract_nested(ld, 'token')
                                 or _extract_nested(ld, 'authentication.token')
                                 or _extract_nested(ld, 'access_token')
                                 or _extract_nested(ld, 'accessToken'))
                        if token:
                            session.headers.update(
                                {'Authorization': f'Bearer {token}'})
                            logger.info(
                                f"    [+] Login at {lpath} — Bearer token set")
                            return session_user_info
                except Exception:
                    continue

            break
        except Exception as e:
            logger.debug(f"    [-] Signup attempt failed: {e}")

    return session_user_info


# Coordinates the DAST workflow pipeline
def run_scan(config: dict):
    """Runs all endpoint fuzzing steps and builds summaries."""
    base_url = config['base_url']
    directory = config['directory']
    timeout = config.get('timeout', 5)
    results_text_file = config.get('output_file', 'dynamic_scan_results.txt')

    setup_logging(results_text_file, verbose=config.get('verbose', False))

    # Locate all backend endpoint structures
    logger.info(f"Scanning directory for endpoints: {directory}")
    all_endpoints = getapi.scan_directory(directory)

    if not all_endpoints:
        logger.info("No endpoints found to scan.")
        return

    # Merge parameter arrays across matching path endpoints
    unique_map: Dict[tuple, Endpoint] = {}
    for ep in all_endpoints:
        k = ep.key()
        if k not in unique_map:
            unique_map[k] = Endpoint(
                method=ep.method, path=ep.path,
                path_params=list(ep.path_params),
                query_params=list(ep.query_params),
                body_params=list(ep.body_params),
                source_file=ep.source_file
            )
        else:
            existing = unique_map[k]
            for p in ep.path_params:
                if p not in existing.path_params:
                    existing.path_params.append(p)
            for p in ep.query_params:
                if p not in existing.query_params:
                    existing.query_params.append(p)
            for p in ep.body_params:
                if p not in existing.body_params:
                    existing.body_params.append(p)

    endpoints = list(unique_map.values())

    # Filter target scopes using path rules
    scope = config.get('scope')
    exclude = config.get('exclude')

    if scope:
        endpoints = [ep for ep in endpoints if fnmatch(ep.path, scope)]
    if exclude:
        endpoints = [ep for ep in endpoints if not fnmatch(ep.path, exclude)]

    # Exclude endpoints utilizing regex path parameters
    pre_filter = len(endpoints)
    endpoints = [ep for ep in endpoints if getapi.is_valid_url_path(ep.path)]
    regex_filtered = pre_filter - len(endpoints)
    if regex_filtered:
        logger.info(f"[*] Filtered {regex_filtered} endpoints with regex meta-characters in path.")

    # Split user creation routes from typical API endpoints
    auth_eps: List[Endpoint] = []
    other_eps: List[Endpoint] = []
    for ep in endpoints:
        pl = ep.path.lower()
        if ("signup" in pl or "register" in pl
                or ("/api/users" in pl and ep.method.upper() == "POST")):
            auth_eps.append(ep)
        else:
            other_eps.append(ep)

    logger.info(
        f"Found {len(endpoints)} scannable endpoints "
        f"({len(auth_eps)} auth-related). "
        f"Starting dynamic scan against: {base_url}\n"
    )

    # Setup scanning variables
    findings: List[Finding] = []
    session = requests.Session()
    throttle = AdaptiveThrottle(
        base_delay=config.get('delay', 0.1),
        min_delay=config.get('delay', 0.1) / 2,
        max_delay=5.0
    )
    session_user_info: dict = {}

    # Inspect home headers for missing policies
    try:
        init_resp = session.get(base_url, timeout=timeout)
        throttle.wait()
        missing = check_security_headers(init_resp)
        if missing:
            logger.info(f"[*] Missing Security Headers: {', '.join(missing)}")
            findings.append(Finding(
                vuln_type="Security Headers", confidence="High",
                method="GET", path="/", parameter="N/A", payload="N/A",
                evidence=f"Missing headers: {', '.join(missing)}",
                response_status=init_resp.status_code
            ))
    except requests.exceptions.RequestException as e:
        logger.info(f"[-] Failed to connect to target: {e}")

    # Run setup authentication logic
    if not config.get('no_auth', False) and auth_eps:
        logger.info("\n" + "*" * 55)
        logger.info("[*] Attempting authentication via discovered endpoints...")
        logger.info("*" * 55)
        session_user_info = attempt_auth(session, base_url, auth_eps, config)
        logger.info(f"[*] Saved Cookies: {session.cookies.get_dict()}")
        if 'Authorization' in session.headers:
            logger.info(
                f"[*] Auth Header: {session.headers['Authorization']}"
            )
        logger.info("[*] Proceeding to scan all endpoints with session...")
        logger.info("*" * 55)

    # Fuzz active endpoints individually
    scan_order = auth_eps + other_eps

    total_eps = len(scan_order)
    for idx, ep in enumerate(scan_order, 1):
        base_path = ep.path
        method = ep.method.upper()

        # Expand generic handlers into test combinations
        methods_to_test = (['GET', 'POST', 'PUT', 'DELETE']
                           if method == 'ALL' else [method])

        for test_method in methods_to_test:
            logger.info(f"\n{'=' * 55}")
            label = (f"{test_method} (from ALL)" if method == 'ALL'
                     else test_method)
            logger.info(f"[*] Testing Endpoint ({idx}/{total_eps}): {label} {base_path}")
            logger.info(f"{'=' * 55}")

            # Normalize path placeholders to safely retrieve baseline responses
            clean_path = _replace_path_params(base_path, ep.path_params, "1")
            base_ep_url = urljoin(base_url, clean_path)

            # Obtain baseline behavior before applying payloads
            baseline_resp, _ = make_request(
                session, test_method, base_ep_url, timeout=timeout
            )
            baseline_status = (baseline_resp.status_code
                               if baseline_resp else None)
            throttle.wait()
            if baseline_resp:
                throttle.record(baseline_resp.status_code)

            # Run fuzzer categorized segments
            for vuln_type, payloads in PAYLOADS.items():
                logger.info(f"  --- Testing for {vuln_type} ---")

                for payload in payloads:
                    # Target individual query, path or body values
                    fuzz_targets = _build_fuzz_targets(ep, test_method)

                    for param_type, param_name in fuzz_targets:
                        target_path, q_params, b_params = _build_request_parts(
                            base_path, ep.path_params,
                            param_type, param_name, payload
                        )
                        url = urljoin(base_url, target_path)

                        response, elapsed = make_request(
                            session, test_method, url,
                            q_params, b_params, timeout=timeout
                        )
                        throttle.wait()
                        if response is not None:
                            throttle.record(response.status_code)

                        # Handle potential blind timing injections
                        if response is None and elapsed >= timeout:
                            if vuln_type == "SQLi" and any(
                                k in payload.upper()
                                for k in ("SLEEP", "DELAY", "PG_SLEEP")
                             ):
                                f = Finding(
                                    vuln_type="SQLi", confidence="Medium",
                                    method=test_method, path=base_path,
                                    parameter=f"{param_type}:{param_name}",
                                    payload=_truncate(payload),
                                    evidence=(f"Request timed out ({elapsed:.1f}s)"
                                              " — possible time-based blind SQLi"),
                                    response_status=0
                                )
                                findings.append(f)
                                logger.info(
                                    f"    [!] [{f.confidence}] {f.evidence} "
                                    f"via {param_name}"
                                )
                            continue

                        if response is None:
                            continue

                        # Invoke vulnerability specific validation rule
                        detections: List[Tuple[str, str]] = []
                        if vuln_type == "SQLi":
                            detections = detect_sqli(
                                response, payload, elapsed, baseline_resp)
                        elif vuln_type == "XSS":
                            detections = detect_xss(
                                response, payload, baseline_resp)
                        elif vuln_type == "IDOR":
                            detections = detect_idor(
                                response, payload, baseline_resp,
                                session_user_info)
                        elif vuln_type == "SSRF":
                            detections = detect_ssrf(
                                response, payload, baseline_resp)
                        elif vuln_type == "Buffer_Overflow":
                            detections = detect_buffer_overflow(
                                response, payload, baseline_resp,
                                baseline_status)

                        for confidence, evidence in detections:
                            f = Finding(
                                vuln_type=vuln_type,
                                confidence=confidence,
                                method=test_method, path=base_path,
                                parameter=f"{param_type}:{param_name}",
                                payload=_truncate(payload),
                                evidence=evidence,
                                response_status=response.status_code
                            )
                            findings.append(f)
                            logger.info(
                                f"    [!] [{confidence}] {evidence} "
                                f"via {param_name}"
                            )

    # Generate scanner summaries
    _generate_text_summary(findings, scan_order)
    _generate_json_report(findings, config, endpoints, results_text_file)
    logger.info(f"\n[+] Text report saved to {results_text_file}")


# Normalizes placeholder parameters in paths
def _replace_path_params(path: str, path_params: List[str],
                         value: str) -> str:
    """Replaces parameterized path tags with real mock values."""
    for pp in path_params:
        path = path.replace(f":{pp}", value)
        path = path.replace(f"{{{pp}}}", value)
        path = path.replace(f"<{pp}>", value)
    return path


# Generates list of variables to target for payload injection
def _build_fuzz_targets(ep: Endpoint,
                        test_method: str) -> List[Tuple[str, str]]:
    """Assembles all path, query, and body parameter tuples to test."""
    targets = []

    for pp in ep.path_params:
        targets.append(('path', pp))

    test_queries = (ep.query_params if ep.query_params
                    else ["q", "query", "id", "search", "url", "file"])
    for qp in test_queries:
        targets.append(('query', qp))

    if test_method in ('POST', 'PUT', 'PATCH'):
        test_bodies = (ep.body_params if ep.body_params
                       else ["email", "password", "id", "data", "url"])
        for bp in test_bodies:
            targets.append(('body', bp))

    if not targets:
        targets = [('query', 'q')]

    return targets


# Prepares parameters and paths with fuzzed value
def _build_request_parts(base_path: str, path_params: List[str],
                         param_type: str, param_name: str,
                         payload) -> tuple:
    """Injects a payload strictly into one targeted parameter location."""
    target_path = base_path
    q_params = {}
    b_params = {}

    if param_type == 'path':
        for pp in path_params:
            repl = str(payload) if pp == param_name else "1"
            target_path = target_path.replace(f":{pp}", repl)
            target_path = target_path.replace(f"{{{pp}}}", repl)
            target_path = target_path.replace(f"<{pp}>", repl)
    else:
        target_path = _replace_path_params(target_path, path_params, "1")
        if param_type == 'query':
            q_params[param_name] = payload
        elif param_type == 'body':
            b_params[param_name] = payload

    return target_path, q_params, b_params


def _truncate(payload, max_len: int = 200) -> str:
    """Shortens massive input representations for logging."""
    s = str(payload)
    if len(s) <= max_len:
        return s
    return f"{s[:50]}... ({len(s)} chars)"


# Assembles final vulnerability report metrics
def _generate_text_summary(findings: List[Finding], endpoints: List[Endpoint]):
    """Outputs visual counts and lists of successful injections."""
    logger.info("\nScan Complete.")
    
    # Determine test metrics
    attempts_per_cat = {cat: 0 for cat in PAYLOADS.keys()}
    attempts_per_cat["Security Headers"] = 1
    
    for ep in endpoints:
        methods_to_test = ['GET', 'POST', 'PUT', 'DELETE'] if ep.method.upper() == 'ALL' else [ep.method.upper()]
        for test_method in methods_to_test:
            targets = _build_fuzz_targets(ep, test_method)
            num_targets = len(targets)
            for cat, payloads in PAYLOADS.items():
                attempts_per_cat[cat] += num_targets * len(payloads)
                
    total_attempts = sum(attempts_per_cat.values())

    logger.info("\n" + "=" * 75)
    logger.info("                     VULNERABILITY ATTEMPTS & SUCCESSES")
    logger.info("=" * 75)
    logger.info(
        f" {'Category':<22} | {'Attempts':<10} | {'Successful':<10} | {'High':<6} | {'Medium':<8} | {'Low':<6}"
    )
    logger.info("-" * 75)

    categories = list(PAYLOADS.keys()) + ["Security Headers"]
    for cat in categories:
        cat_f = [f for f in findings if f.vuln_type == cat]
        h = sum(1 for f in cat_f if f.confidence == "High")
        m = sum(1 for f in cat_f if f.confidence == "Medium")
        lo = sum(1 for f in cat_f if f.confidence == "Low")
        t = h + m + lo
        att = attempts_per_cat.get(cat, 0)
        logger.info(
            f" {cat:<22} | {att:<10} | {t:<10} | {h:<6} | {m:<8} | {lo:<6}"
        )

    logger.info("=" * 75)
    
    # Compile vulnerable endpoint lists
    logger.info("\n" + "=" * 75)
    logger.info("                     VULNERABILITY BREAKDOWN")
    logger.info("=" * 75)
    
    total_categorized_endpoints = 0
    for cat in categories:
        cat_f = [f for f in findings if f.vuln_type == cat]
        if not cat_f:
            continue
        
        # Dedup path-method instances
        unique_eps = set((f.method, f.path) for f in cat_f)
        count = len(unique_eps)
        total_categorized_endpoints += count
        
        logger.info(f" {cat} ({count} endpoints):")
        for method, path in sorted(unique_eps):
            logger.info(f"   - {method} {path}")
        logger.info("")
        
    logger.info("=" * 75)
    
    total = len(findings)
    h_all = sum(1 for f in findings if f.confidence == "High")
    m_all = sum(1 for f in findings if f.confidence == "Medium")
    l_all = sum(1 for f in findings if f.confidence == "Low")
    
    logger.info("                     FINAL SUMMARY")
    logger.info("=" * 75)
    logger.info(f" Total Attempts: {total_attempts}")
    logger.info(f" Total Number of Vulnerabilities: {total_categorized_endpoints}")
    logger.info(f" Total Findings: {total}")
    logger.info(f" High: {h_all}  |  Medium: {m_all}  |  Low: {l_all}")
    logger.info("=" * 75)


# Outputs structural scanner results file
def _generate_json_report(findings: List[Finding], config: dict,
                          endpoints: list, text_file: str):
    """Saves detailed run context and list findings into JSON format."""
    output_format = config.get('output_format', 'both')
    if output_format not in ('json', 'both'):
        return

    json_file = text_file.replace('.txt', '.json')
    if json_file == text_file:
        json_file = text_file + '.json'

    h = sum(1 for f in findings if f.confidence == "High")
    m = sum(1 for f in findings if f.confidence == "Medium")
    lo = sum(1 for f in findings if f.confidence == "Low")

    report = {
        "scan_metadata": {
            "target": config['base_url'],
            "directory": config['directory'],
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "endpoints_scanned": len(endpoints),
            "scanner_version": "2.0.0"
        },
        "findings": [asdict(f) for f in findings],
        "summary": {
            "total": len(findings),
            "by_confidence": {"High": h, "Medium": m, "Low": lo},
            "by_type": {
                cat: sum(1 for f in findings if f.vuln_type == cat)
                for cat in list(PAYLOADS.keys()) + ["Security Headers"]
            }
        }
    }

    with open(json_file, 'w', encoding='utf-8') as jf:
        json.dump(report, jf, indent=2, ensure_ascii=False)
    logger.info(f"[+] JSON report saved to {json_file}")


# Command line parser builder
def parse_args():
    parser = argparse.ArgumentParser(
        description=(
            "DAST Scanner — Fuzzes web application endpoints for "
            "SQLi, XSS, SSRF, IDOR, and Buffer Overflow vulnerabilities."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python dynamic_scan.py http://localhost:3000 ./juice-shop
  python dynamic_scan.py http://localhost:3000 ./myapp --scope "/api/*" --delay 0.5
  python dynamic_scan.py http://localhost:3000 ./myapp --no-auth --exclude "/static/*"
  python dynamic_scan.py http://localhost:3000 ./myapp --auth-config auth.json --output-format json
"""
    )
    parser.add_argument("base_url",
                        help="Base URL of the running web application")
    parser.add_argument("directory",
                        help="Directory containing the application source code")
    parser.add_argument("--delay", type=float, default=0.1,
                        help="Base delay between requests in seconds (default: 0.1)")
    parser.add_argument("--timeout", type=int, default=5,
                        help="Request timeout in seconds (default: 5)")
    parser.add_argument("--scope",
                        help="Only scan paths matching this glob (e.g. '/api/*')")
    parser.add_argument("--exclude",
                        help="Exclude paths matching this glob (e.g. '/static/*')")
    parser.add_argument("--auth-email",
                        help="Email for auto-signup (default: auto-generated)")
    parser.add_argument("--auth-password",
                        help="Password for auto-signup (default: ScannerPass123!)")
    parser.add_argument("--auth-config",
                        help="Path to JSON file with custom auth configuration")
    parser.add_argument("--no-auth", action="store_true",
                        help="Skip automatic signup/login")
    parser.add_argument("--output-format",
                        choices=["text", "json", "both"], default="both",
                        help="Output format (default: both)")
    parser.add_argument("--output-file",
                        default="dynamic_scan_results.txt",
                        help="Output text file path (default: dynamic_scan_results.txt)")
    parser.add_argument("--verbose", action="store_true",
                        help="Enable verbose / debug output")
    return parser.parse_args()


# Direct script execution hook
if __name__ == "__main__":
    args = parse_args()

    if not os.path.exists(args.directory) or not os.path.isdir(args.directory):
        print(f"Error: Directory '{args.directory}' does not exist.")
        sys.exit(1)

    config = {
        'base_url':         args.base_url,
        'directory':        args.directory,
        'delay':            args.delay,
        'timeout':          args.timeout,
        'scope':            args.scope,
        'exclude':          args.exclude,
        'auth_email':       args.auth_email,
        'auth_password':    args.auth_password,
        'auth_config_file': args.auth_config,
        'no_auth':          args.no_auth,
        'output_format':    args.output_format,
        'output_file':      args.output_file,
        'verbose':          args.verbose,
    }

    run_scan(config)