import subprocess
import sys
import os
import shutil
import site
import re

def find_semgrep():
    # Attempt to find semgrep executable in PATH natively
    semgrep_path = shutil.which("semgrep")
    if semgrep_path:
        return semgrep_path
    
    # Fallback 1: Python user-level Scripts directory
    # On Windows Store Python, this is often inside a version-specific folder
    ver = sys.version_info
    python_ver_dir = f"Python{ver.major}{ver.minor}"
    user_scripts = os.path.join(site.getuserbase(), python_ver_dir, "Scripts", "semgrep.exe")
    if os.path.exists(user_scripts):
        return user_scripts

    # Fallback 2: General user scripts
    user_scripts_gen = os.path.join(site.getuserbase(), "Scripts", "semgrep.exe")
    if os.path.exists(user_scripts_gen):
        return user_scripts_gen

    # Fallback 3: Python environment-level Scripts directory
    env_scripts = os.path.join(sys.prefix, "Scripts", "semgrep.exe")
    if os.path.exists(env_scripts):
        return env_scripts

    # If all else fails, rely on the OS to find 'semgrep'
    return "semgrep"

def run_advanced_scan(target_dir):
    if not os.path.isdir(target_dir):
        print(f"[-] Error: '{target_dir}' is not a valid directory.")
        sys.exit(1)

    print(f"[*] Starting Deep Security Audit using Semgrep: {os.path.abspath(target_dir)}")
    print("[*] Target Flaws: SQLi, XSS, IDOR, SSRF, Buffer Overflows and more")
    print("-" * 60)

    # We locate semgrep for finding security issues in code across multiple languages
    semgrep_exe = find_semgrep()
    semgrep_dir = os.path.dirname(semgrep_exe) if semgrep_exe != "semgrep" else ""
    
    cmd = [
        semgrep_exe,
        "scan",
        "--config", "auto",
        target_dir
    ]

    try:
        # Augment PATH so that semgrep can find pysemgrep
        env = os.environ.copy()
        if semgrep_dir and semgrep_dir not in env.get("PATH", ""):
            env["PATH"] = semgrep_dir + os.pathsep + env.get("PATH", "")
            
        # Force Python/Semgrep to use UTF-8 to prevent encoding crashes on Windows
        env["PYTHONUTF8"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"

        output_file_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "semgrep_scanner.txt")

        # Execute the scan and stream output to the file
        process = subprocess.run(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8")
        
        with open(output_file_path, "w", encoding="utf-8") as out_file:
            out_file.write(process.stdout)
            
            # Semgrep uses lines like "  ❱ src/...: rule-id" or similar based on output format. 
            # A common semgrep finding line is a rule ID like `  severity: rule.id` or similar
            # Since standard semgrep output indicates the rule id next to a bullet or arrow
            # like `  ❯ python.flask.security.xss...`
            # Let's extract rule IDs using a regex
            found_count = 0
            category_counts = {}
            for line in process.stdout.split('\n'):
                # matching common output `❯ rule.id` or similar markers
                match = re.search(r'❯\s*([a-zA-Z0-9_.-]+)', line)
                if match:
                    category = match.group(1)
                    category_counts[category] = category_counts.get(category, 0) + 1
                    found_count += 1
            
            out_file.write("\n" + "-" * 60 + "\n")
            out_file.write(f"[+] Total potential issues flagged: {found_count}\n")
            out_file.write("\n[+] Breakdown by Category:\n")
            if not category_counts:
                out_file.write("    None found.\n")
            for category, count in category_counts.items():
                out_file.write(f"    - {category}: {count}\n")
                
        print("\n" + "-" * 60)
        print(f"[+] Total potential issues flagged: {found_count}")
        print("\n[+] Breakdown by Category:")
        if not category_counts:
            print("    None found.")
        for category, count in category_counts.items():
            print(f"    - {category}: {count}")
        
        if process.returncode == 0:
            print(f"\n[+] Scan complete. No high-risk vulnerabilities found. Results saved to {output_file_path}")
        elif process.returncode == 1:
            print(f"\n[!] Scan finished. Review the findings saved in {output_file_path}")
        else:
            print("[-] Error: Semgrep may not be installed or failed.")
            print("[*] Install it with: pip install semgrep")

    except FileNotFoundError:
        print("[-] Error: Semgrep executable not found.")
        print("[*] Ensure it is installed and in your PATH: pip install semgrep")
    except Exception as e:
        print(f"[-] Unexpected error: {e}")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python semgrep_scanner.py <directory>")
        sys.exit(1)

    # Resolve target directory relative to the script's location
    script_dir = os.path.dirname(os.path.abspath(__file__))
    target_path = os.path.join(script_dir, sys.argv[1])

    run_advanced_scan(target_path)
