import os
import re
import json
import argparse
from pathlib import Path
from datetime import datetime

# =============================================================================
#  SECURITY POLICY
# =============================================================================

# User-controlled data entry points that introduce taint.
SOURCES = [
    'req.body',
    'req.query',
    'req.params',
    'req.headers',
    'req.cookies',
    'process.env',
]

# Generic variable names that need high propagation confidence before reporting,
# to avoid flooding reports with common identifiers like 'id' or 'data'.
HIGH_CARDINALITY_NAMES = {
    'id', 'data', 'name', 'value', 'result', 'res', 'req',
    'err', 'error', 'msg', 'message', 'text', 'key', 'item',
    'user', 'info', 'input', 'output', 'obj', 'val', 'param',
}

# Sanitizer call patterns; a tainted variable passed through any of these is considered clean.
SANITIZER_PATTERNS = [
    r'parseInt\s*\(',
    r'parseFloat\s*\(',
    r'Number\s*\(',
    r'encodeURIComponent\s*\(',
    r'encodeURI\s*\(',
    r'escape\s*\(',
    r'DOMPurify\.sanitize\s*\(',
    r'validator\.escape\s*\(',
    r'validator\.whitelist\s*\(',
    r'xss\s*\(',
    r'sanitize\s*\(',
    r'htmlspecialchars\s*\(',
    r'he\.encode\s*\(',
    r'_.escapeRegExp\s*\(',
    r'parameterize\s*\(',
    r'sql\.format\s*\(',
    r'mysql\.escape\s*\(',
    r'pg\.escapeLiteral\s*\(',
    r'sequelize\.escape\s*\(',
    r'knex\.raw\s*\(\s*[\'"`][^\'"`]*\?',  # parameterized knex call
]

# Vulnerability sinks grouped by type; each entry is (regex_pattern, vuln_type, severity).
SINKS = [

    # SQL Injection sinks — database query calls that may execute raw SQL.
    (r'db\.query\s*\(',               'SQL Injection',    'HIGH'),
    (r'sequelize\.query\s*\(',        'SQL Injection',    'HIGH'),
    (r'connection\.query\s*\(',       'SQL Injection',    'HIGH'),
    (r'pool\.query\s*\(',             'SQL Injection',    'HIGH'),
    (r'client\.query\s*\(',           'SQL Injection',    'HIGH'),
    (r'knex\.raw\s*\(',               'SQL Injection',    'HIGH'),
    (r'mongoose\.(?:find|findOne|findById|update|remove|deleteOne|deleteMany|aggregate)\s*\(', 'SQL Injection', 'HIGH'),
    (r'Model\.(?:find|findOne|findById|update|remove|deleteOne|deleteMany)\s*\(', 'SQL Injection', 'HIGH'),
    (r'\$where\s*:',                  'SQL Injection',    'HIGH'),  # MongoDB $where operator
    (r'\.raw\s*\(',                   'SQL Injection',    'HIGH'),

    # XSS sinks — output channels that render HTML or execute scripts.
    (r'res\.(?:status\s*\(\s*\d+\s*\)\s*\.)? send\s*\(',   'XSS', 'MEDIUM'),
    (r'res\.json\s*\(',               'XSS',              'MEDIUM'),
    (r'res\.write\s*\(',              'XSS',              'MEDIUM'),
    (r'res\.end\s*\(',                'XSS',              'MEDIUM'),
    (r'innerHTML\s*=',                'XSS',              'MEDIUM'),
    (r'outerHTML\s*=',                'XSS',              'MEDIUM'),
    (r'document\.write\s*\(',         'XSS',              'MEDIUM'),
    (r'insertAdjacentHTML\s*\(',      'XSS',              'MEDIUM'),
    (r'eval\s*\(',                    'XSS',              'HIGH'),
    (r'setTimeout\s*\(',              'XSS',              'MEDIUM'),
    (r'setInterval\s*\(',             'XSS',              'MEDIUM'),
    (r'new\s+Function\s*\(',          'XSS',              'HIGH'),

    # SSRF sinks — HTTP client calls that may reach attacker-controlled URLs.
    (r'axios\.(?:get|post|put|patch|delete|request|head)\s*\(', 'SSRF', 'MEDIUM'),
    (r'fetch\s*\(',                   'SSRF',             'MEDIUM'),
    (r'http\.(?:get|request)\s*\(',   'SSRF',             'MEDIUM'),
    (r'https\.(?:get|request)\s*\(',  'SSRF',             'MEDIUM'),
    (r'got\s*\(',                     'SSRF',             'MEDIUM'),
    (r'got\.(?:get|post|put|patch|delete)\s*\(', 'SSRF', 'MEDIUM'),
    (r'request\s*\(',                 'SSRF',             'MEDIUM'),
    (r'needle\.(?:get|post|put|delete|request)\s*\(', 'SSRF', 'MEDIUM'),
    (r'superagent\.(?:get|post|put|delete)\s*\(', 'SSRF', 'MEDIUM'),
    (r'node-fetch\s*\(',              'SSRF',             'MEDIUM'),
    (r'urllib\.request\s*\(',         'SSRF',             'MEDIUM'),

    # Buffer Overflow sinks — low-level buffer operations with user-controlled size.
    (r'Buffer\.allocUnsafe\s*\(',     'Buffer Overflow',  'LOW'),
    (r'Buffer\.from\s*\(',            'Buffer Overflow',  'LOW'),
    (r'\.copy\s*\(',                  'Buffer Overflow',  'LOW'),
    (r'\.write\s*\(',                 'Buffer Overflow',  'LOW'),
    (r'\.readUInt',                   'Buffer Overflow',  'LOW'),
    (r'\.writeUInt',                  'Buffer Overflow',  'LOW'),
    (r'\.slice\s*\(',                 'Buffer Overflow',  'LOW'),
    (r'new\s+ArrayBuffer\s*\(',       'Buffer Overflow',  'LOW'),
    (r'new\s+SharedArrayBuffer\s*\(', 'Buffer Overflow',  'LOW'),
]

# DB lookup patterns used by IDORDetector to detect object retrieval by user-supplied ID.
IDOR_LOOKUP_SINKS = [
    r'findById\s*\(',
    r'findOne\s*\(',
    r'findByPk\s*\(',
    r'findUnique\s*\(',
    r'where\s*\(\s*\{?\s*id\s*:',
    r'\.get\s*\(\s*id',
    r'findByIdAndUpdate\s*\(',
    r'findByIdAndDelete\s*\(',
    r'findByIdAndRemove\s*\(',
    r'getById\s*\(',
    r'fetchById\s*\(',
    r'loadById\s*\(',
    r'\.findAll\s*\(\s*\{?\s*where\s*:',
]

# Authorization check patterns; presence of any of these before a DB lookup suppresses an IDOR finding.
AUTHZ_PATTERNS = [
    r'req\.user',
    r'req\.session',
    r'authorize\s*\(',
    r'isAuthorized\s*\(',
    r'hasPermission\s*\(',
    r'checkPermission\s*\(',
    r'authenticate\s*\(',
    r'verifyToken\s*\(',
    r'passport\.',
    r'acl\.',
    r'rbac\.',
    r'middleware',
    r'guard\s*\(',
    r'canActivate\s*\(',
    r'requireRole\s*\(',
]

# Filesystem traversal exclusions and file extension whitelist for scanning.
SKIP_DIRS   = {'node_modules', '.git', 'dist', 'build', 'coverage', '.next', 'vendor', '__pycache__'}
SKIP_FILES  = {'.min.js', '.min.ts', '.map', '.lock', '-lock.js'}
SCAN_EXTS   = {'.js', '.ts', '.mjs', '.cjs', '.jsx', '.tsx'}

SEVERITY_ORDER = {'HIGH': 0, 'MEDIUM': 1, 'LOW': 2}

# =============================================================================
#  PRE-PROCESSING
# =============================================================================

# Compiled once at module load for performance.
_RE_LINE_COMMENT   = re.compile(r'//.*$')
_RE_BLOCK_COMMENT  = re.compile(r'/\*.*?\*/', re.DOTALL)
_RE_TEMPLATE_STR   = re.compile(r'`[^`]*`')
_RE_DOUBLE_STR     = re.compile(r'\"(?:[^\"\\]|\\.)*\"')
_RE_SINGLE_STR     = re.compile(r"'(?:[^'\\]|\\.)*'")

_COMPILED_SANITIZERS = [re.compile(p) for p in SANITIZER_PATTERNS]
_COMPILED_SOURCES    = [re.compile(re.escape(s)) for s in SOURCES]
_COMPILED_SINKS      = [(re.compile(p), vt, sv) for p, vt, sv in SINKS]
_COMPILED_IDOR_SINKS = [re.compile(p) for p in IDOR_LOOKUP_SINKS]
_COMPILED_AUTHZ      = [re.compile(p) for p in AUTHZ_PATTERNS]

# Matches route registration lines like: app.get('/path', handler())
_COMPILED_ROUTE_PATTERNS = [
    re.compile(
        r'(?:app|router|server)\.(get|post|put|patch|delete|head|options|all|use)\s*\(\s*[\'"`]([^\'"`]+)[\'"`]',
        re.IGNORECASE,
    ),
]

# Step 1: extract HTTP method, path, and the remaining argument list from a route line.
_RE_ROUTE_PREFIX = re.compile(
    r'(?:app|router|server)\.(get|post|put|patch|delete|head|options|all|use)\s*\(\s*'
    r'[\'"`]([^\'"`]+)[\'"`]'        # endpoint path
    r'(.*)',                          # rest of line (middleware/handler args)
    re.IGNORECASE,
)

# Step 2: find all function-call identifiers in the route argument list.
_RE_FUNC_CALL_ARG = re.compile(
    r'([a-zA-Z_$][a-zA-Z0-9_$.]*)  \s*\('
)

# Matches a handler passed as a reference (no call parens) at the end of a route args list.
_RE_FUNC_REF_ARG = re.compile(
    r',\s*([a-zA-Z_$][a-zA-Z0-9_$]*)\s*\)\s*$'
)

# Captures the full source expression, e.g. req.params.id or req.body['key'].
_RE_SOURCE_EXPR = re.compile(
    r'(req\.(?:params|query|body|headers|cookies)'
    r'(?:\.[a-zA-Z_$][a-zA-Z0-9_$]*|\[\s*[\'"`][^\'"`]*[\'"`]\s*\])?)'
)

# Extracts the parameter name from dot notation, e.g. req.params.id → id.
_RE_PARAM_NAME = re.compile(
    r'req\.(?:params|query|body|headers|cookies)\.([a-zA-Z_$][a-zA-Z0-9_$]*)'
)

# Extracts the parameter name from bracket notation, e.g. req.params['id'] → id.
_RE_PARAM_NAME_BRACKET = re.compile(
    r'req\.(?:params|query|body|headers|cookies)\[\s*[\'"`]([^\'"`]*)[\'"`]\s*\]'
)

# Matches function declarations in several JS/TS styles (named, arrow, method shorthand).
_RE_FUNC_DECL = re.compile(
    r'(?:'
    r'(?:export\s+)?(?:async\s+)?function\s+([a-zA-Z_$][a-zA-Z0-9_$]*)'           # function foo
    r'|'
    r'(?:export\s+)?(?:const|let|var)\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*(?:async\s+)?(?:function|\(|[a-zA-Z_$])'  # const foo = () =>
    r'|'
    r'([a-zA-Z_$][a-zA-Z0-9_$]*)\s*(?::\s*[^=]+)?\s*\((?:[^)]*)\)\s*(?::\s*[^{]+)?\s*\{'  # method shorthand
    r')'
)


def _extract_param_name(source_expr: str):
    """Return the parameter name from a source expression, or None if not found."""
    if not source_expr:
        return None
    match = _RE_PARAM_NAME.search(source_expr)
    if match:
        return match.group(1)
    match = _RE_PARAM_NAME_BRACKET.search(source_expr)
    if match:
        return match.group(1)
    return None


def _preserve_newlines_in_block_comment(match: re.Match) -> str:
    """Replace a block comment with whitespace that preserves its line count."""
    newline_count = match.group(0).count('\n')
    return '/* */' + '\n' * newline_count


def strip_noise(source: str) -> str:
    """
    Remove comments and blank out string literal contents so that sink/source
    patterns inside comments or string examples do not produce false positives.
    Block-comment newlines are preserved to keep cleaned-line indices aligned.
    """
    source = _RE_BLOCK_COMMENT.sub(_preserve_newlines_in_block_comment, source)
    lines = []
    for line in source.splitlines():
        line = _RE_LINE_COMMENT.sub('', line)
        line = _RE_TEMPLATE_STR.sub('``', line)
        line = _RE_DOUBLE_STR.sub('""', line)
        line = _RE_SINGLE_STR.sub("''", line)
        lines.append(line)
    return '\n'.join(lines)


def extract_tainted_vars(line: str) -> set:
    """
    Return variable names that receive tainted data on this line.
    Handles simple assignment, object destructuring, and array destructuring.
    """
    found = set()

    # Object destructuring: const { id, name } = <source>
    destr = re.search(
        r'(?:const|let|var)\s*\{([^}]+)\}\s*=',
        line
    )
    if destr:
        found.update(re.findall(r'\b([a-zA-Z_$][a-zA-Z0-9_$]*)\b', destr.group(1)))
        return found

    # Array destructuring: const [first, second] = <source>
    arr_destr = re.search(
        r'(?:const|let|var)\s*\[([^\]]+)\]\s*=',
        line
    )
    if arr_destr:
        found.update(re.findall(r'\b([a-zA-Z_$][a-zA-Z0-9_$]*)\b', arr_destr.group(1)))
        return found

    # Simple assignment: const x = ... / let x = ... / x =
    simple = re.search(
        r'(?:(?:const|let|var)\s+)?([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=(?!=)',
        line
    )
    if simple:
        name = simple.group(1).strip()
        if name not in ('if', 'while', 'for', 'return', 'export', 'import'):
            found.add(name)

    return found


def is_sanitized(line: str, var: str) -> bool:
    """Return True if `var` is re-assigned through a known sanitizer on this line."""
    if not re.search(rf'\b{re.escape(var)}\b', line):
        return False
    for pattern in _COMPILED_SANITIZERS:
        if pattern.search(line):
            return True
    return False

# =============================================================================
#  TAINT VARIABLE STATE
# =============================================================================

class TaintedVar:
    """
    Represents a single tainted variable with a propagation confidence score.
    High-cardinality names (e.g. 'id', 'data') require confidence >= 0.85 to report;
    all others require >= 0.5.
    """
    __slots__ = ('name', 'confidence', 'origin_line', 'source_expr')

    def __init__(self, name: str, confidence: float = 1.0, origin_line: int = 0,
                 source_expr: str = ''):
        self.name        = name
        self.confidence  = confidence
        self.origin_line = origin_line
        self.source_expr = source_expr

    def is_reportable(self) -> bool:
        if self.name in HIGH_CARDINALITY_NAMES:
            return self.confidence >= 0.85
        return self.confidence >= 0.5


# =============================================================================
#  FUNCTION EXTRACTION HELPERS
# =============================================================================

def _extract_functions(lines: list) -> list:
    """
    Parse source lines and return a list of function descriptors.
    Each descriptor: {'name', 'start_line', 'end_line', 'body'} (1-indexed lines).
    Uses brace-depth counting to find function boundaries.
    """
    functions = []
    i = 0
    while i < len(lines):
        line = lines[i]
        match = _RE_FUNC_DECL.search(line)
        if match:
            func_name = match.group(1) or match.group(2) or match.group(3)
            if func_name and func_name not in (
                'if', 'while', 'for', 'return', 'export', 'import',
                'switch', 'catch', 'else', 'try', 'class',
            ):
                is_const_decl = match.group(2) is not None  # const/let/var pattern

                # Skip single-expression arrow functions (no block body).
                if is_const_decl and '{' not in lines[i]:
                    if i + 1 < len(lines) and '{' in lines[i + 1]:
                        pass  # block body starts on next line; proceed
                    else:
                        i += 1
                        continue

                # Track brace depth to find the closing brace.
                start_line = i + 1  # 1-indexed
                depth = 0
                found_open = False
                j = i
                while j < len(lines):
                    for ch in lines[j]:
                        if ch == '{':
                            depth += 1
                            found_open = True
                        elif ch == '}':
                            depth -= 1
                    if found_open and depth <= 0:
                        end_line = j + 1  # 1-indexed
                        body = '\n'.join(lines[i:j + 1])
                        functions.append({
                            'name':       func_name,
                            'start_line': start_line,
                            'end_line':   end_line,
                            'body':       body,
                        })
                        i = j + 1
                        break
                    j += 1
                else:
                    # EOF reached without closing brace.
                    body = '\n'.join(lines[i:])
                    functions.append({
                        'name':       func_name,
                        'start_line': start_line,
                        'end_line':   len(lines),
                        'body':       body,
                    })
                    i = len(lines)
                continue
        i += 1
    return functions


def _find_enclosing_function(functions: list, line_no: int):
    """Return the innermost function enclosing the given 1-indexed line, or None."""
    best = None
    for fn in functions:
        if fn['start_line'] <= line_no <= fn['end_line']:
            if best is None or (fn['end_line'] - fn['start_line']) < (best['end_line'] - best['start_line']):
                best = fn
    return best


def _find_all_enclosing_functions(functions: list, line_no: int) -> list:
    """Return all functions enclosing the given line, sorted innermost-first."""
    enclosing = [fn for fn in functions if fn['start_line'] <= line_no <= fn['end_line']]
    enclosing.sort(key=lambda fn: fn['end_line'] - fn['start_line'])
    return enclosing


# =============================================================================
#  ENDPOINT COLLECTOR  (Pass 1)
# =============================================================================

class EndpointCollector:
    """
    First-pass scanner that maps handler function names to their HTTP routes.
    Parses lines like: app.get('/api/users', authenticate, getUsers)
    and builds: {'getUsers': [('GET', '/api/users')], ...}
    """

    def __init__(self):
        # function_name -> list of (method, endpoint)
        self.endpoint_map: dict[str, list[tuple[str, str]]] = {}

    def collect(self, file_list: list) -> None:
        """Scan every file for route registrations and populate endpoint_map."""
        for file_path in file_list:
            try:
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as fh:
                    raw = fh.read()
            except OSError:
                continue

            for line in raw.splitlines():
                self._parse_line(line)

    def _parse_line(self, line: str) -> None:
        """Try to extract a route registration from a single line."""
        m = _RE_ROUTE_PREFIX.search(line)
        if not m:
            return

        method   = m.group(1).upper()
        if method == 'USE':
            method = 'ALL'  # app.use() applies to all HTTP methods
        endpoint = m.group(2)
        rest     = m.group(3)  # argument list after the path string

        # The last function-call in the args is typically the handler.
        call_matches = _RE_FUNC_CALL_ARG.findall(rest)
        if call_matches:
            raw_name = call_matches[-1]
            self._add(raw_name, method, endpoint)
            return

        # Fallback: handler passed by reference without call parens.
        ref_match = _RE_FUNC_REF_ARG.search(rest)
        if ref_match:
            raw_name = ref_match.group(1)
            self._add(raw_name, method, endpoint)

    def _add(self, raw_name: str, method: str, endpoint: str) -> None:
        """Normalize the handler name (strip namespace prefix) and store the mapping."""
        bare_name = raw_name.rsplit('.', 1)[-1]  # twoFactorAuth.verify -> verify
        for key in {bare_name, raw_name}:
            if key not in self.endpoint_map:
                self.endpoint_map[key] = []
            if (method, endpoint) not in self.endpoint_map[key]:
                self.endpoint_map[key].append((method, endpoint))

    def lookup(self, func_name: str) -> tuple:
        """
        Return (method, endpoint) for a function name.
        Returns ('Unknown', 'Unknown') if not found.
        """
        if not func_name:
            return ('Unknown', 'Unknown')
        entries = self.endpoint_map.get(func_name)
        if entries:
            return entries[0]
        return ('Unknown', 'Unknown')

    def lookup_all(self, func_name: str) -> list:
        """Return all (method, endpoint) pairs for a function name."""
        if not func_name:
            return []
        return self.endpoint_map.get(func_name, [])


# =============================================================================
#  IDOR DETECTOR
# =============================================================================

class IDORDetector:
    """
    Detects Insecure Direct Object Reference (IDOR) patterns:
    a user-supplied ID flows into a DB lookup without a prior authorization check.
    """

    def scan(self, lines: list, rel_path: str, endpoint_map: EndpointCollector) -> list:
        findings   = []
        seen       = set()
        in_scope   = False
        authz_seen = False
        id_tainted = False
        scope_depth = 0

        current_endpoint  = None
        current_method    = None
        route_scope_depth = 0
        source_expr       = None
        param_name        = None

        functions = _extract_functions(lines)

        for line_no, line in enumerate(lines, 1):

            # Track brace depth to detect scope exits.
            scope_depth += line.count('{') - line.count('}')
            if scope_depth <= 0:
                in_scope   = False
                authz_seen = False
                id_tainted = False
                scope_depth = 0
                current_endpoint  = None
                current_method    = None
                source_expr       = None
                param_name        = None

            # Detect route definition lines.
            for route_re in _COMPILED_ROUTE_PATTERNS:
                route_match = route_re.search(line)
                if route_match:
                    current_method    = route_match.group(1).upper()
                    current_endpoint  = route_match.group(2)
                    route_scope_depth = scope_depth
                    if any(p.search(line) for p in _COMPILED_AUTHZ):
                        authz_seen = True

            # Reset route context when exiting its scope.
            if current_endpoint and scope_depth < route_scope_depth:
                current_endpoint  = None
                current_method    = None

            # Mark as tainted when a user-supplied ID-like value enters the scope.
            if any(p.search(line) for p in _COMPILED_SOURCES):
                if re.search(r'\b(?:id|_id|userId|productId|orderId|resourceId)\b', line):
                    id_tainted = True
                    in_scope   = True
                    src_match   = _RE_SOURCE_EXPR.search(line)
                    source_expr = src_match.group(1) if src_match else None
                    param_name  = _extract_param_name(source_expr) if source_expr else None

            # Record any authorization signal in scope.
            if any(p.search(line) for p in _COMPILED_AUTHZ):
                authz_seen = True

            # Flag DB lookup sinks that receive a tainted ID without authorization.
            if id_tainted and in_scope:
                for sink_re in _COMPILED_IDOR_SINKS:
                    if sink_re.search(line):
                        key = (rel_path, line_no)
                        if key not in seen and not authz_seen:
                            seen.add(key)

                            enc_fn = _find_enclosing_function(functions, line_no)
                            if enc_fn:
                                code_block = enc_fn['body']
                                resolved_endpoint = current_endpoint or 'Unknown'
                                resolved_method   = current_method or 'Unknown'
                                # Walk from innermost to outermost to find a registered endpoint.
                                for candidate_fn in _find_all_enclosing_functions(functions, line_no):
                                    ep_method, ep_path = endpoint_map.lookup(candidate_fn['name'])
                                    if ep_path != 'Unknown':
                                        resolved_endpoint = ep_path
                                        resolved_method   = ep_method
                                        break
                            else:
                                code_block        = line.strip()
                                resolved_endpoint = current_endpoint or 'Unknown'
                                resolved_method   = current_method or 'Unknown'

                            # File-level fallback: search all functions in the file.
                            if resolved_endpoint in ('Unknown', None):
                                for fn in functions:
                                    ep_method, ep_path = endpoint_map.lookup(fn['name'])
                                    if ep_path != 'Unknown':
                                        resolved_endpoint = ep_path
                                        resolved_method   = ep_method
                                        break

                            # Filename-based fallback for router modules registered via app.use().
                            if resolved_endpoint in ('Unknown', None):
                                file_stem = Path(rel_path).stem
                                ep_method, ep_path = endpoint_map.lookup(file_stem)
                                if ep_path != 'Unknown':
                                    resolved_endpoint = ep_path
                                    resolved_method   = ep_method

                            findings.append({
                                'type':                 'IDOR',
                                'severity':             'MEDIUM',
                                'file':                 rel_path,
                                'line':                 line_no,
                                'code':                 code_block,
                                'sink':                 sink_re.pattern,
                                'trigger':              'User-supplied ID → DB lookup without authorization check',
                                'endpoint':             resolved_endpoint,
                                'method':               resolved_method,
                                'source_location':      source_expr or 'Unknown',
                                'auth_required':        authz_seen,
                                'vulnerable_parameter': param_name or 'Unknown',
                            })

        return findings


# =============================================================================
#  MAIN TAINT SCANNER
# =============================================================================

class TaintScanner:
    """
    Line-by-line taint tracker for JS/TS files.
    Tracks user-controlled data from sources to sinks, covering SQLi, XSS, SSRF,
    and Buffer Overflow. Deduplicates findings by (file, line, sink) key.
    """

    def __init__(self):
        self.findings = []
        self._seen    = set()  # dedup key: (file, line_no, sink_pattern)

    def scan_file(self, file_path: str, rel_path: str,
                  endpoint_map: EndpointCollector) -> None:
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as fh:
                raw = fh.read()
        except OSError:
            return

        cleaned_source = strip_noise(raw)
        original_lines = raw.splitlines()
        cleaned_lines  = cleaned_source.splitlines()

        # Ensure both line lists have the same length.
        while len(cleaned_lines) < len(original_lines):
            cleaned_lines.append('')

        functions = _extract_functions(original_lines)

        tainted: dict[str, TaintedVar] = {}  # name -> TaintedVar

        current_endpoint  = None
        current_method    = None
        route_scope_depth = 0
        auth_in_scope     = False
        scope_depth       = 0

        for line_no, (orig_line, clean_line) in enumerate(
                zip(original_lines, cleaned_lines), 1):

            # Maintain scope depth to reset route context on exit.
            scope_depth += clean_line.count('{') - clean_line.count('}')
            if current_endpoint and scope_depth < route_scope_depth:
                current_endpoint  = None
                current_method    = None
                auth_in_scope     = False

            # Detect route registration lines.
            for route_re in _COMPILED_ROUTE_PATTERNS:
                route_match = route_re.search(clean_line)
                if route_match:
                    current_method    = route_match.group(1).upper()
                    current_endpoint  = route_match.group(2)
                    route_scope_depth = scope_depth
                    auth_in_scope     = False
                    if any(p.search(clean_line) for p in _COMPILED_AUTHZ):
                        auth_in_scope = True

            # Record authorization patterns anywhere in the current scope.
            if any(p.search(clean_line) for p in _COMPILED_AUTHZ):
                auth_in_scope = True

            # Step 1: Remove variables that pass through a sanitizer.
            for var_name in list(tainted.keys()):
                if is_sanitized(clean_line, var_name):
                    del tainted[var_name]

            # Step 2: Detect direct source assignment and mark variables as tainted.
            has_source = any(p.search(clean_line) for p in _COMPILED_SOURCES)

            if has_source:
                src_match   = _RE_SOURCE_EXPR.search(clean_line)
                source_expr = src_match.group(1) if src_match else ''

                for var_name in extract_tainted_vars(clean_line):
                    confidence = 1.0
                    tainted[var_name] = TaintedVar(var_name, confidence,
                                                  line_no, source_expr)

            # Step 3: Propagate taint via assignment chaining (new_var = tainted_var).
            for var_name, tv in list(tainted.items()):
                chain = re.search(
                    rf'(?:const|let|var)?\s*([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=(?!=)\s*.*?\b{re.escape(var_name)}\b',
                    clean_line
                )
                if chain:
                    new_name = chain.group(1).strip()
                    if new_name not in ('if', 'while', 'for', 'return'):
                        # Decay confidence slightly on each propagation step.
                        new_conf = tv.confidence * 0.9
                        if new_name not in tainted or tainted[new_name].confidence < new_conf:
                            tainted[new_name] = TaintedVar(new_name, new_conf,
                                                          line_no, tv.source_expr)

            # Step 4: Check whether any sink pattern appears on this line.
            for sink_re, vuln_type, severity in _COMPILED_SINKS:
                if not sink_re.search(clean_line):
                    continue

                # Case A: source and sink on the same line.
                if has_source:
                    src_m       = _RE_SOURCE_EXPR.search(clean_line)
                    src_loc     = src_m.group(1) if src_m else 'Unknown'
                    param       = _extract_param_name(src_loc)
                    self._emit(rel_path, line_no, orig_line, vuln_type,
                               severity, sink_re.pattern,
                               'Direct source-to-sink flow',
                               functions=functions,
                               endpoint_map=endpoint_map,
                               fallback_endpoint=current_endpoint,
                               fallback_method=current_method,
                               source_location=src_loc,
                               auth_required=auth_in_scope,
                               vulnerable_parameter=param)
                    continue

                # Case B: a previously tainted variable reaches the sink.
                for var_name, tv in tainted.items():
                    if not tv.is_reportable():
                        continue
                    if re.search(rf'\b{re.escape(var_name)}\b', clean_line):
                        param = _extract_param_name(tv.source_expr)
                        self._emit(rel_path, line_no, orig_line, vuln_type,
                                   severity, sink_re.pattern,
                                   f"Tainted variable '{var_name}' "
                                   f"(assigned at line {tv.origin_line})",
                                   functions=functions,
                                   endpoint_map=endpoint_map,
                                   fallback_endpoint=current_endpoint,
                                   fallback_method=current_method,
                                   source_location=tv.source_expr or None,
                                   auth_required=auth_in_scope,
                                   vulnerable_parameter=param)

    def _emit(self, rel_path, line_no, code_line,
              vuln_type, severity, sink_pattern, trigger,
              functions=None, endpoint_map=None,
              fallback_endpoint=None, fallback_method=None,
              source_location=None, auth_required=False,
              vulnerable_parameter=None):
        key = (rel_path, line_no, sink_pattern)
        if key in self._seen:
            return
        self._seen.add(key)

        # Resolve the enclosing function body and matched HTTP endpoint.
        resolved_endpoint = fallback_endpoint or 'Unknown'
        resolved_method   = fallback_method or 'Unknown'
        code_block        = code_line.strip()

        if functions is not None:
            enc_fn = _find_enclosing_function(functions, line_no)
            if enc_fn:
                code_block = enc_fn['body']

                # Walk from innermost to outermost function to find a registered endpoint.
                if endpoint_map is not None:
                    for candidate_fn in _find_all_enclosing_functions(functions, line_no):
                        ep_method, ep_path = endpoint_map.lookup(candidate_fn['name'])
                        if ep_path != 'Unknown':
                            resolved_endpoint = ep_path
                            resolved_method   = ep_method
                            break

            # File-level fallback for helper functions not nested inside a route handler.
            if endpoint_map is not None and resolved_endpoint in ('Unknown', None):
                for fn in functions:
                    ep_method, ep_path = endpoint_map.lookup(fn['name'])
                    if ep_path != 'Unknown':
                        resolved_endpoint = ep_path
                        resolved_method   = ep_method
                        break

            # Filename-based fallback: use the file stem (e.g. 'dataErasure' from routes/dataErasure.ts).
            if endpoint_map is not None and resolved_endpoint in ('Unknown', None):
                file_stem = Path(rel_path).stem
                ep_method, ep_path = endpoint_map.lookup(file_stem)
                if ep_path != 'Unknown':
                    resolved_endpoint = ep_path
                    resolved_method   = ep_method

        self.findings.append({
            'type':                 vuln_type,
            'severity':             severity,
            'file':                 rel_path,
            'line':                 line_no,
            'code':                 code_block,
            'sink':                 sink_pattern,
            'trigger':              trigger,
            'endpoint':             resolved_endpoint,
            'method':               resolved_method,
            'source_location':      source_location or 'Unknown',
            'auth_required':        auth_required,
            'vulnerable_parameter': vulnerable_parameter or 'Unknown',
        })


# =============================================================================
#  FILE COLLECTION
# =============================================================================

def collect_files(target_dir: Path) -> list:
    """Walk target_dir and return paths of all scannable JS/TS source files."""
    collected = []
    for root, dirs, files in os.walk(target_dir):
        # Prune ignored directories so os.walk does not descend into them.
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]

        for file in files:
            if any(file.endswith(ext) for ext in SKIP_FILES):
                continue
            if Path(file).suffix in SCAN_EXTS:
                collected.append(os.path.join(root, file))

    return sorted(collected)


# =============================================================================
#  SCAN ORCHESTRATOR
# =============================================================================

def scan_all(file_list: list, base_dir: Path) -> list:
    """Run the taint scanner and IDOR detector over every file and return merged findings."""

    # Pass 1: build the endpoint -> function-name map.
    endpoint_collector = EndpointCollector()
    endpoint_collector.collect(file_list)

    ep_count = sum(len(v) for v in endpoint_collector.endpoint_map.values())
    print(f"[*] Endpoints collected : {ep_count} route registration(s)")

    # Pass 2: scan each file for vulnerabilities.
    taint_scanner = TaintScanner()
    idor_detector = IDORDetector()
    all_findings  = []

    for file_path in file_list:
        rel_path = os.path.relpath(file_path, base_dir)
        taint_scanner.scan_file(file_path, rel_path, endpoint_collector)

        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as fh:
                raw = fh.read()
            cleaned = strip_noise(raw)
            idor_findings = idor_detector.scan(cleaned.splitlines(), rel_path,
                                               endpoint_collector)
            all_findings.extend(idor_findings)
        except OSError:
            pass

    all_findings.extend(taint_scanner.findings)

    # Sort by type, then severity (HIGH first), then file path, then line number.
    severity_order_desc = {'HIGH': 0, 'MEDIUM': 1, 'LOW': 2}
    all_findings.sort(key=lambda f: (
        f.get('type', ''),
        severity_order_desc.get(f.get('severity', ''), 99),
        f.get('file', ''),
        f.get('line', 0),
    ))

    return all_findings


# =============================================================================
#  REPORT GENERATION
# =============================================================================

SEVERITY_TAG = {
    'HIGH':   '[HIGH  ]',
    'MEDIUM': '[MEDIUM]',
    'LOW':    '[LOW   ]',
}


def write_txt_report(findings: list, output_path: Path,
                     target_dir: str, file_count: int) -> None:
    timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    sep       = '=' * 63

    with open(output_path, 'w', encoding='utf-8') as out:
        out.write(f"\n{sep}\n")
        out.write(f"  TAINT ANALYSIS REPORT\n")
        out.write(f"  Target   : {target_dir}\n")
        out.write(f"  Scanned  : {file_count} file(s)\n")
        out.write(f"  Generated: {timestamp}\n")
        out.write(f"{sep}\n\n")

        if not findings:
            out.write("  No vulnerabilities detected.\n")
        else:
            current_type = None
            for f in findings:
                if f['type'] != current_type:
                    current_type = f['type']
                    out.write(f"\n{'─' * 63}\n")
                    out.write(f"  {current_type.upper()} FINDINGS\n")
                    out.write(f"{'─' * 63}\n")

                out.write(f"\n{SEVERITY_TAG[f['severity']]} {f['type']}\n")
                out.write(f"  Location  : {f['file']}:{f['line']}\n")
                out.write(f"  Endpoint  : {f.get('endpoint', 'Unknown')}\n")
                out.write(f"  Method    : {f.get('method', 'Unknown')}\n")
                out.write(f"  Source    : {f.get('source_location', 'Unknown')}\n")
                out.write(f"  Auth Req  : {f.get('auth_required', False)}\n")
                out.write(f"  Parameter : {f.get('vulnerable_parameter', 'Unknown')}\n")
                out.write(f"  Trigger   : {f['trigger']}\n")
                out.write(f"  Sink      : {f['sink']}\n")
                # Indent multiline code blocks for readability.
                code = f['code']
                if '\n' in code:
                    out.write(f"  Code      :\n")
                    for code_line in code.splitlines():
                        out.write(f"    | {code_line}\n")
                else:
                    out.write(f"  Code      : {code}\n")

        out.write(f"\n{sep}\n")
        out.write(f"  SUMMARY\n")
        out.write(f"{sep}\n")
        out.write(f"  Total findings : {len(findings)}\n\n")

        category_counts: dict[str, int] = {}
        severity_counts: dict[str, int] = {}
        for f in findings:
            category_counts[f['type']]    = category_counts.get(f['type'], 0) + 1
            severity_counts[f['severity']] = severity_counts.get(f['severity'], 0) + 1

        out.write("  By severity:\n")
        for sev in ('HIGH', 'MEDIUM', 'LOW'):
            count = severity_counts.get(sev, 0)
            out.write(f"    {sev:<8}: {count}\n")

        out.write("\n  By vulnerability type:\n")
        for cat, count in sorted(category_counts.items()):
            out.write(f"    {cat:<20}: {count}\n")

        out.write(f"\n{sep}\n")


def write_json_report(findings: list, output_path: Path,
                      target_dir: str, file_count: int) -> None:
    payload = {
        'meta': {
            'target':      target_dir,
            'files_scanned': file_count,
            'generated':   datetime.now().isoformat(),
            'total':       len(findings),
        },
        'summary': {
            'by_severity': {
                sev: sum(1 for f in findings if f['severity'] == sev)
                for sev in ('HIGH', 'MEDIUM', 'LOW')
            },
            'by_type': {
                vuln_type: sum(1 for f in findings if f['type'] == vuln_type)
                for vuln_type in sorted({f['type'] for f in findings})
            },
        },
        'findings': findings,
    }
    with open(output_path, 'w', encoding='utf-8') as out:
        json.dump(payload, out, indent=2)


def evaluate_severities_with_llm(findings: list) -> list:
    """Re-evaluate finding severities using an OpenAI LLM and a local severity matrix."""
    if not findings:
        return findings
    try:
        try:
            from dotenv import load_dotenv
            load_dotenv()
        except ImportError:
            pass
        from openai import OpenAI
        client = OpenAI(api_key=os.environ.get("OPENAI_API_KEY"))
    except ImportError:
        print("[!] 'openai' package not found, skipping LLM evaluation")
        return findings
    except Exception as e:
        print(f"[!] Evaluation setup error: {e}")
        return findings

    try:
        with open('vulnerability_severity_matrix.json', 'r', encoding='utf-8') as f:
            matrix = json.load(f)
    except Exception as e:
        print(f"[!] Could not load vulnerability_severity_matrix.json: {e}")
        return findings

    print("[*] Evaluating findings severity using LLM...")
    for idx, (f) in enumerate(findings):
        v_type = f.get('type', '')
        matching_key = None
        for k in matrix.keys():
            if v_type.lower() in k.lower():
                matching_key = k
                break
        
        if not matching_key:
            continue

        matrix_info = json.dumps(matrix[matching_key], indent=2)
        prompt = f"""You are a security expert. Evaluate the following vulnerability finding and determine its severity based on the provided severity matrix categories.

Vulnerability Type: {v_type}
Finding Details:
File: {f.get('file')}
Line: {f.get('line')}
Code: {f.get('code')}
Trigger: {f.get('trigger')}
Sink: {f.get('sink')}

Severity Matrix for this type:
{matrix_info}

Respond ONLY with the severity level (Low, Medium, or High) that best matches the finding, with no additional text or Markdown formatting.
"""
        try:
            response = client.chat.completions.create(
                model="gpt-5.4-mini",
                messages=[{"role": "user", "content": prompt}],
                temperature=0.0
            )
            val = response.choices[0].message.content.strip().upper()
            if 'HIGH' in val or 'CRITICAL' in val:
                f['severity'] = 'HIGH'
            elif 'MEDIUM' in val:
                f['severity'] = 'MEDIUM'
            elif 'LOW' in val:
                f['severity'] = 'LOW'
        except Exception as e:
            print(f"[!] LLM eval failed for finding {idx}: {e}")
            
    return findings


# =============================================================================
#  ENTRY POINT
# =============================================================================

def run_sast(target_dir: str, fmt: str = 'txt') -> None:
    base_dir    = Path.cwd()
    full_path   = (base_dir / target_dir).resolve()

    if not full_path.exists():
        print(f"[!] Target directory not found: {full_path}")
        return

    print(f"[*] Scanning : {full_path}")
    file_list = collect_files(full_path)
    print(f"[*] Files found : {len(file_list)}")

    if not file_list:
        print("[*] No scannable files found. Exiting.")
        return

    findings = scan_all(file_list, base_dir)
    findings = evaluate_severities_with_llm(findings)

    # Re-sort after LLM may have changed severities.
    severity_order_desc = {'HIGH': 0, 'MEDIUM': 1, 'LOW': 2}
    findings.sort(key=lambda f: (
        f.get('type', ''),
        severity_order_desc.get(f.get('severity', ''), 99),
        f.get('file', ''),
        f.get('line', 0),
    ))

    # Build a timestamped output filename to avoid overwriting previous reports.
    timestamp   = datetime.now().strftime('%Y%m%d_%H%M%S')
    safe_target = re.sub(r'[^a-zA-Z0-9_\-]', '_', target_dir.strip('/\\'))
    stem        = f"taint_report_{safe_target}_{timestamp}"

    if fmt == 'json':
        out_path = base_dir / f"{stem}.json"
        write_json_report(findings, out_path, str(full_path), len(file_list))
    else:
        out_path = base_dir / f"{stem}.txt"
        write_txt_report(findings, out_path, str(full_path), len(file_list))

    # Print a summary to the console.
    print(f"\n{'-' * 63}")
    print(f"  Scan complete  -- {len(findings)} finding(s)")
    sev_counts = {s: sum(1 for f in findings if f['severity'] == s)
                  for s in ('HIGH', 'MEDIUM', 'LOW')}
    for sev, count in sev_counts.items():
        print(f"    {sev:<8}: {count}")
    print(f"\n  Report saved -> {out_path}")
    print(f"{'-' * 63}\n")


if __name__ == '__main__':
    parser = argparse.ArgumentParser(
        description='Static taint-analysis scanner for Node.js/TypeScript web apps.'
    )
    parser.add_argument(
        'directory',
        help='Target directory to scan (relative to current working directory).'
    )
    parser.add_argument(
        '--format', '-f',
        choices=['txt', 'json'],
        default='txt',
        help='Output report format. Default: txt'
    )
    args = parser.parse_args()
    run_sast(args.directory, fmt=args.format)
