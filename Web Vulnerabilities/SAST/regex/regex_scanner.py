import os
import re
import sys
import argparse
from pathlib import Path

# These regex patterns look for common "sinks" and "sources" in Javascript/Typescript
SIGNATURES = {
    "SQL Injection (SQLi)": [
        r"\.query\(.*?\$\{",                  # Template literals in queries
        r"db\.all\(.*? \+ ",                   # String concatenation in SQLite/SQL
        r"sequelize\.query\(.*?\{",            # Raw Sequelize queries without replacements
        r"db\.(run|exec)\(.*? \+ ",            # String concatenation in SQLite
        r"knex\.raw\(.*?req\.",                # Knex raw queries with req input
        r"typeorm.*?\.query\(.*?\+",           # TypeORM raw queries with concatenation
        r"executeSql\(.*?\$\{.*?\}\)",         # Hardcoded template strings in explicit SQL modes
    ],
    "Cross-Site Scripting (XSS)": [
        r"\.innerHTML\s*=",                    # Standard DOM XSS
        r"dangerouslySetInnerHTML",            # React-specific
        r"\[innerHtml\]",                      # Angular-specific
        r"bypassSecurityTrustHtml",            # Angular security bypass
        r"\.outerHTML\s*=",                    # OuterHTML injection
        r"document\.(write|writeln)\(",        # Old school DOM XSS
        r"v-html=",                            # Vue-specific
        r"res\.send\(.*?req\.",                # Reflected XSS via express send
    ],
    "Insecure Direct Object Reference (IDOR)": [
        # Flagging where user-controlled input directly reaches a DB query
        r"findById\(req\.params\.",           
        r"(findOne|findAll)\(\{.*where:.*req\.(body|params|query)",
        r"findByPk\(req\.(params|body|query)\.",
        r"(update|destroy|delete)\(\{.*where:.*req\.", # Insecure update/delete
        r"db\.collection\(.*?\)\.(find|findOne|updateOne|deleteOne)\(\{.*?req\.", # MongoDB IDOR
        r"findByIdAndUpdate\(req\.",           # Mongoose direct update
    ],
    "Server-Side Request Forgery (SSRF)": [
        r"(axios|request|http|https|unirest|needle|got|make-fetch-happen)\.?[a-zA-Z]*\(.*?(req\.(query|body|params)|url|uri|href)",
        r"fetch\(.*?(req\.(query|body|params)|url|uri|href)",
        r"superagent\.(get|post|put|patch|del)\(.*?req\.", # Superagent module
        r"bent\(.*?req\.",                     # Bent request module
    ],
    "Buffer Overflow": [
        r"new Buffer\(",                       # Deprecated and insecure Buffer constructor
        r"Buffer\.allocUnsafe\(",              # Potential for uninitialized memory leak
        r"Buffer\.allocUnsafeSlow\(",          # Another uninitialized buffer method
        r"Buffer\.from\(.*?req\.",             # Creating buffers directly from user input
    ]
}

def scan_juice_shop(target_dir):
    script_location = Path(__file__).parent
    full_path = script_location / target_dir
    output_file_path = script_location / "regex_scanner.txt"

    if not full_path.exists() or not full_path.is_dir():
        print(f"Error: Directory '{target_dir}' not found in {script_location}")
        sys.exit(1)

    with open(output_file_path, "w", encoding="utf-8") as out_file:
        print(f"[*] Starting scan in: {full_path}", file=out_file)
        print("-" * 60, file=out_file)
    
        found_count = 0
        category_counts = {v_type: 0 for v_type in SIGNATURES}
    
        # Walk through the directory
        for root, dirs, files in os.walk(full_path):
            # Skip node_modules and other irrelevant directories
            dirs[:] = [d for d in dirs if d not in ['node_modules', '.git', 'dist', 'build'] and not d.startswith('.')]
            
            for file in files:
                # Only scan specific file extensions, excluding minified files
                if file.endswith(('.js', '.ts')) and not file.endswith('.min.js'):
                    file_path = os.path.join(root, file)
                    
                    try:
                        with open(file_path, 'r', encoding='utf-8') as f:
                            lines = f.readlines()
                            for i, line in enumerate(lines):
                                for v_type, patterns in SIGNATURES.items():
                                    for pattern in patterns:
                                        if re.search(pattern, line):
                                            relative_path = os.path.relpath(file_path, script_location)
                                            print(f"[!] {v_type} POTENTIAL MATCH", file=out_file)
                                            print(f"    File: {relative_path}", file=out_file)
                                            print(f"    Line {i+1}: {line.strip()}\n", file=out_file)
                                            found_count += 1
                                            category_counts[v_type] += 1
                    except (UnicodeDecodeError, PermissionError):
                        continue
    
        print("-" * 60, file=out_file)
        print(f"[+] Scan Complete. Total potential issues flagged: {found_count}", file=out_file)
        print("\n[+] Breakdown by Category:", file=out_file)
        for category, count in category_counts.items():
            print(f"    - {category}: {count}", file=out_file)
            
        print("-" * 60)
        print(f"[+] Scan Complete. Total potential issues flagged: {found_count}")
        print("\n[+] Breakdown by Category:")
        for category, count in category_counts.items():
            print(f"    - {category}: {count}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Simple SAST Scanner for Juice Shop")
    parser.add_argument("directory", help="The name of the juice-shop directory (located in the same folder as this script)")
    
    args = parser.parse_args()
    scan_juice_shop(args.directory)