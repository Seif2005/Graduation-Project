"""Extracts API endpoints from web application source code across various languages and specs."""

import json
import logging
import os
import re
import sys
from typing import List

from endpoint import Endpoint

# Logger setup
logger = logging.getLogger("getapi")

# Supported file extensions and directory exclusions
EXTENSIONS = {'.js', '.ts', '.jsx', '.tsx', '.mjs', '.cjs', '.py', '.java',
              '.go', '.php', '.rb', '.kt', '.cs'}

EXCLUDE_DIRS = {'node_modules', '.git', 'venv', '__pycache__', 'dist', 'build',
                'coverage', 'tmp', '.next', '.nuxt', 'vendor', 'bower_components'}

# Standard built-in objects that are not route routers
NON_ROUTER_OBJECTS = frozenset({
    'options', 'config', 'settings', 'opts', 'cache', 'map', 'set',
    'math', 'object', 'array', 'string', 'json', 'console',
    'document', 'window', 'process', 'module', 'exports',
    'fs', 'path', 'os', 'util', 'http', 'https', 'crypto',
    'buffer', 'stream', 'url', 'promise', 'date', 'error',
    'event', 'proxy', 'reflect', 'symbol', 'number', 'boolean',
    'localstorage', 'sessionstorage', 'indexeddb', 'navigator',
    'request', 'response', 'req', 'res', 'ctx', 'context',
    'logger', 'log', 'env', 'params', 'headers', 'body',
    'dict', 'list', 'tuple', 'self', 'this', 'super', 'cls'
})


# Validates if path is a standard URL without regex metacharacters
def is_valid_url_path(path: str) -> bool:
    """Checks if a URL path contains invalid regex metacharacters."""
    # Remove standard path parameter placeholders
    cleaned = re.sub(r':[a-zA-Z0-9_]+', '', path)
    cleaned = re.sub(r'\{[a-zA-Z0-9_]+\}', '', cleaned)
    cleaned = re.sub(r'<[a-zA-Z0-9_]+>', '', cleaned)
    # Check for remaining regex-specific characters
    return not re.search(r'[?*+|()\[\]{}\\]', cleaned)


# Extracts parameters from path, query, and body in a code block
def extract_parameters_from_chunk(chunk: str, path: str) -> dict:
    """Identifies path, query, and body parameters in code."""
    params = {
        'path_params': [],
        'query_params': [],
        'body_params': []
    }

    # Match various path parameter formats
    path_param_matches = re.findall(
        r'(?::([a-zA-Z0-9_]+)|\{([a-zA-Z0-9_]+)\}|<([a-zA-Z0-9_]+)>)', path
    )
    for p_tuple in path_param_matches:
        param_name = next((v for v in p_tuple if v), None)
        if param_name and param_name not in params['path_params']:
            params['path_params'].append(param_name)

    if not chunk:
        return params

    # Detect query parameter patterns
    query_matches = re.findall(
        r'(?:query\.|args\.get\([\'"]|RequestParam\([\'"]|queryParam\([\'"])'
        r'([a-zA-Z0-9_]+)', chunk, re.IGNORECASE
    )
    for q in query_matches:
        if q and q not in params['query_params']:
            params['query_params'].append(q)

    # Detect request body parameters
    body_matches = re.findall(
        r'(?:body\.|json\.get\([\'"]|bodyParam\([\'"])'
        r'([a-zA-Z0-9_]+)', chunk, re.IGNORECASE
    )
    for b in body_matches:
        if b and b not in params['body_params']:
            params['body_params'].append(b)

    return params


# Extracts the handler block based on matching braces
def get_code_chunk(content: str, start_idx: int, max_len: int = 2000) -> str:
    """Extracts function block content with brace balancing."""
    chunk = content[start_idx:start_idx + max_len]
    depth = 0
    end = len(chunk)

    for i, ch in enumerate(chunk):
        if ch == '{':
            depth += 1
        elif ch == '}':
            if depth == 0:
                end = i
                break
            depth -= 1

    # End early at another route start or spacing
    for stop_word in ['\napp.', '\nrouter.', '\n\n']:
        pos = chunk.find(stop_word)
        if 0 < pos < end:
            end = pos

    return chunk[:end]


# Parses OpenAPI/Swagger files
def parse_openapi_file(file_path: str) -> List[Endpoint]:
    """Parses endpoints from OpenAPI JSON or YAML documents."""
    endpoints = []

    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            raw = f.read()

        data = None
        if file_path.endswith('.json'):
            data = json.loads(raw)
        else:
            # Attempt to parse YAML format
            try:
                import yaml
                data = yaml.safe_load(raw)
            except ImportError:
                logger.debug(f"[getapi] PyYAML not installed — skipping YAML spec: {file_path}")
                return endpoints
            except Exception:
                return endpoints

        if not data or 'paths' not in data:
            return endpoints

        http_methods = {'get', 'post', 'put', 'delete', 'patch', 'options', 'head'}

        for path, path_item in data['paths'].items():
            if not isinstance(path_item, dict):
                continue

            for method, operation in path_item.items():
                if method.lower() not in http_methods:
                    continue
                if not isinstance(operation, dict):
                    continue

                ep_params = {
                    'path_params': [],
                    'query_params': [],
                    'body_params': []
                }

                # Collect route parameters
                params_list = operation.get('parameters', [])
                params_list += path_item.get('parameters', [])

                for param in params_list:
                    if not isinstance(param, dict):
                        continue
                    name = param.get('name', '')
                    location = param.get('in', '')
                    if location == 'path' and name:
                        ep_params['path_params'].append(name)
                    elif location == 'query' and name:
                        ep_params['query_params'].append(name)

                # Parse requestBody for OpenAPI 3.x
                request_body = operation.get('requestBody', {})
                if isinstance(request_body, dict):
                    content = request_body.get('content', {})
                    for content_type, media in content.items():
                        if isinstance(media, dict):
                            schema = media.get('schema', {})
                            if isinstance(schema, dict):
                                props = schema.get('properties', {})
                                ep_params['body_params'].extend(props.keys())

                # Parse body parameters for Swagger 2.x
                for param in params_list:
                    if isinstance(param, dict) and param.get('in') == 'body':
                        schema = param.get('schema', {})
                        if isinstance(schema, dict):
                            props = schema.get('properties', {})
                            ep_params['body_params'].extend(props.keys())

                endpoints.append(Endpoint(
                    method=method.upper(),
                    path=path,
                    path_params=ep_params['path_params'],
                    query_params=ep_params['query_params'],
                    body_params=list(set(ep_params['body_params'])),
                    source_file=file_path
                ))

    except Exception as e:
        logger.warning(f"[getapi] Failed to parse OpenAPI spec {file_path}: {e}")

    return endpoints


# Extracts endpoints from a single code file based on patterns
def extract_endpoints_from_file(file_path: str) -> List[Endpoint]:
    """Scans code files using framework patterns to find routes."""
    endpoints = []

    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as file:
            content = file.read()

        # Match Express/Node routes
        pattern1 = re.compile(
            r'(\w+)\s*\.\s*'
            r'(get|post|put|delete|patch|options|all|use|head)\s*\(\s*'
            r'(\[.*?\]|[\'"`]/[^\'"`]*[\'"`])',
            re.IGNORECASE
        )
        for match in pattern1.finditer(content):
            obj_name = match.group(1).lower()
            # Exclude false-positive helper object calls
            if obj_name in NON_ROUTER_OBJECTS:
                continue

            method = match.group(2).upper()
            if method == 'USE':
                method = 'ALL'

            args = match.group(3)
            paths = re.findall(r'[\'"`](/[^\'"`]*)[\'"`]', args)
            chunk = get_code_chunk(content, match.end())

            for p in paths:
                params = extract_parameters_from_chunk(chunk, p)
                endpoints.append(Endpoint(
                    method=method, path=p,
                    path_params=params['path_params'],
                    query_params=params['query_params'],
                    body_params=params['body_params'],
                    source_file=file_path
                ))

        # Match chained Express routes
        for match in re.finditer(
            r'\broute\s*\(\s*[\'"`](/[^\'"`]*)[\'"`]\)', content, re.IGNORECASE
        ):
            path = match.group(1)
            chunk = get_code_chunk(content, match.end())
            params = extract_parameters_from_chunk(chunk, path)

            method_matches = re.finditer(
                r'\.(get|post|put|delete|patch|options|all|head)\s*\(',
                chunk, re.IGNORECASE
            )
            for mmatch in method_matches:
                endpoints.append(Endpoint(
                    method=mmatch.group(1).upper(), path=path,
                    path_params=params['path_params'],
                    query_params=params['query_params'],
                    body_params=params['body_params'],
                    source_file=file_path
                ))

        # Match Python Flask/FastAPI route decorators
        pattern3 = re.compile(
            r'@(?:app|blueprint|router|bp)?\.'
            r'?(route|get|post|put|delete|patch|options|head)\s*\(\s*'
            r'[\'"`](/[^\'"`\s]*)[\'"`]',
            re.IGNORECASE
        )
        for match in pattern3.finditer(content):
            method_or_route = match.group(1).upper()
            path = match.group(2)
            chunk = get_code_chunk(content, match.end())
            params = extract_parameters_from_chunk(chunk, path)

            if method_or_route == 'ROUTE':
                sub_content = content[match.end():match.end() + 150]
                methods_match = re.search(r'methods\s*=\s*\[(.*?)\]', sub_content)
                if methods_match:
                    methods = re.findall(r'[\'"`]([^\'"`]+)[\'"`]', methods_match.group(1))
                    for m in methods:
                        endpoints.append(Endpoint(
                            method=m.upper(), path=path,
                            path_params=params['path_params'],
                            query_params=params['query_params'],
                            body_params=params['body_params'],
                            source_file=file_path
                        ))
                else:
                    endpoints.append(Endpoint(
                        method='GET', path=path,
                        path_params=params['path_params'],
                        query_params=params['query_params'],
                        body_params=params['body_params'],
                        source_file=file_path
                    ))
            else:
                endpoints.append(Endpoint(
                    method=method_or_route, path=path,
                    path_params=params['path_params'],
                    query_params=params['query_params'],
                    body_params=params['body_params'],
                    source_file=file_path
                ))

        # Match Java Spring Boot mappings
        pattern4 = re.compile(
            r'@(Get|Post|Put|Delete|Patch|Request)Mapping\s*\(\s*'
            r'(?:value\s*=\s*)?'
            r'((?:\{.*?\})|\[.*?\]|[\'"`]/[^\'"`]*[\'"`])',
            re.IGNORECASE
        )
        for match in pattern4.finditer(content):
            method = match.group(1).upper()
            if method == 'REQUEST':
                method = 'ALL'

            args = match.group(2)
            paths = re.findall(r'[\'"`](/[^\'"`]*)[\'"`]', args)
            chunk = get_code_chunk(content, match.end())

            for p in paths:
                params = extract_parameters_from_chunk(chunk, p)
                endpoints.append(Endpoint(
                    method=method, path=p,
                    path_params=params['path_params'],
                    query_params=params['query_params'],
                    body_params=params['body_params'],
                    source_file=file_path
                ))

        # Match PHP Laravel route definitions
        pattern5 = re.compile(
            r'Route::(get|post|put|delete|patch|options|any)\s*\(\s*'
            r'[\'"`](/[^\'"`]*)[\'"`]',
            re.IGNORECASE
        )
        for match in pattern5.finditer(content):
            method = match.group(1).upper()
            if method == 'ANY':
                method = 'ALL'
            path = match.group(2)
            chunk = get_code_chunk(content, match.end())
            params = extract_parameters_from_chunk(chunk, path)
            endpoints.append(Endpoint(
                method=method, path=path,
                path_params=params['path_params'],
                query_params=params['query_params'],
                body_params=params['body_params'],
                source_file=file_path
            ))

    except Exception as e:
        # Log unexpected file read or parse issues
        logger.warning(f"[getapi] Failed to parse {file_path}: {e}")

    return endpoints


# Scans entire directory for endpoints
def scan_directory(directory: str) -> List[Endpoint]:
    """Discovers endpoints recursively across workspace folders."""
    all_endpoints = []

    openapi_names = {
        'openapi.json', 'openapi.yaml', 'openapi.yml',
        'swagger.json', 'swagger.yaml', 'swagger.yml'
    }

    for root, dirs, files in os.walk(directory):
        dirs[:] = [d for d in dirs if d not in EXCLUDE_DIRS]

        for file in files:
            file_path = os.path.join(root, file)

            # Detect and parse OpenAPI specifications
            if file.lower() in openapi_names:
                logger.info(f"[getapi] Found OpenAPI spec: {file_path}")
                spec_endpoints = parse_openapi_file(file_path)
                for ep in spec_endpoints:
                    ep.source_file = file_path
                    all_endpoints.append(ep)
                continue

            # Ignore minified files
            if file.endswith('.min.js'):
                continue

            if any(file.endswith(ext) for ext in EXTENSIONS):
                endpoints = extract_endpoints_from_file(file_path)
                for ep in endpoints:
                    ep.source_file = file_path
                    all_endpoints.append(ep)

    return all_endpoints


# Command line interface execution
def main():
    if len(sys.argv) < 2:
        print("Usage: python getapi.py <directory name>")
        sys.exit(1)

    directory = sys.argv[1]

    if not os.path.isdir(directory):
        print(f"Error: Directory '{directory}' does not exist.")
        sys.exit(1)

    # Initialize standalone logging
    logging.basicConfig(level=logging.INFO, format='%(message)s')

    print(f"Scanning directory: {directory} ...\n")
    all_endpoints = scan_directory(directory)

    if not all_endpoints:
        print("No endpoints found.")
        return

    print(f"{'METHOD':<8} | {'ENDPOINT':<50} | {'PARAMS'}")
    print("-" * 100)

    # Unique endpoints tracking
    unique_endpoints = {}
    for ep in all_endpoints:
        key = ep.key()
        if key not in unique_endpoints:
            unique_endpoints[key] = {
                'files': set(),
                'path_params': set(),
                'query_params': set(),
                'body_params': set()
            }

        rel_path = os.path.relpath(ep.source_file, directory)
        unique_endpoints[key]['files'].add(rel_path)
        unique_endpoints[key]['path_params'].update(ep.path_params)
        unique_endpoints[key]['query_params'].update(ep.query_params)
        unique_endpoints[key]['body_params'].update(ep.body_params)

    # Display format output filtering
    valid_count = 0
    skipped_count = 0
    for (method, path), data in sorted(unique_endpoints.items(), key=lambda x: (x[0][1], x[0][0])):
        if not is_valid_url_path(path):
            skipped_count += 1
            continue

        valid_count += 1
        files_str = ", ".join(sorted(list(data['files'])))
        params_str_parts = []
        if data['path_params']:
            params_str_parts.append(f"route: {','.join(data['path_params'])}")
        if data['query_params']:
            params_str_parts.append(f"query: {','.join(data['query_params'])}")
        if data['body_params']:
            params_str_parts.append(f"body: {','.join(data['body_params'])}")

        params_str = " | ".join(params_str_parts) if params_str_parts else "none"

        print(f"{method:<8} | {path:<50} | [ {params_str} ] ({files_str})")

    if skipped_count:
        print(f"\n[*] Skipped {skipped_count} endpoints with regex meta-characters in path.")
    print(f"\nTotal: {valid_count} valid endpoints displayed.")


if __name__ == "__main__":
    main()
