import subprocess
import sys
import os
import re

def run_advanced_scan(target_dir):
    if not os.path.isdir(target_dir):
        print(f"[-] Error: '{target_dir}' is not a valid directory.")
        sys.exit(1)

    # We use Bandit for finding common security issues in Python code
    cmd = [
        sys.executable,
        "-m",
        "bandit",
        "-r", # Recursive scan
        target_dir
    ]

    try:
        # Execute the scan and capture output
        process = subprocess.run(cmd, capture_output=True, text=True)
        
        output_file_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bandit_scanner.txt")
        with open(output_file_path, "w", encoding="utf-8") as f:
            f.write(f"[*] Starting Deep Security Audit: {os.path.abspath(target_dir)}\n")
            f.write("[*] Target Flaws: SQLi, XSS, IDOR, SSRF, Buffer Overflows\n")
            f.write("-" * 60 + "\n")
            f.write(process.stdout)
            f.write(process.stderr)
            
            if process.returncode == 0:
                f.write("\n[+] Scan complete. No high-risk vulnerabilities found.\n")
            elif process.returncode == 1:
                f.write("\n[!] Scan finished. Review the findings above.\n")
            else:
                f.write("\n[-] Error: Bandit may not be installed or failed.\n")
                f.write("[*] Install it with: pip install bandit\n")
                
            # Parse output for category counts
            found_count = 0
            category_counts = {}
            for line in process.stdout.split('\n'):
                match = re.search(r'Issue: \[([A-Z0-9]+:.*?)\]', line)
                if match:
                    category = match.group(1)
                    category_counts[category] = category_counts.get(category, 0) + 1
                    found_count += 1
            
            f.write("-" * 60 + "\n")
            f.write(f"[+] Total potential issues flagged: {found_count}\n")
            f.write("\n[+] Breakdown by Category:\n")
            if not category_counts:
                f.write("    None found.\n")
            for category, count in category_counts.items():
                f.write(f"    - {category}: {count}\n")
                
        print("-" * 60)
        print(f"[+] Total potential issues flagged: {found_count}")
        print("\n[+] Breakdown by Category:")
        if not category_counts:
            print("    None found.")
        for category, count in category_counts.items():
            print(f"    - {category}: {count}")
                
        print(f"[*] Scan complete. Results saved to {output_file_path}")

    except Exception as e:
        print(f"[-] Unexpected error: {e}")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python expert_scanner.py <directory>")
        sys.exit(1)

    # Resolve target directory relative to the script's location
    script_dir = os.path.dirname(os.path.abspath(__file__))
    target_path = os.path.join(script_dir, sys.argv[1])

    run_advanced_scan(target_path)