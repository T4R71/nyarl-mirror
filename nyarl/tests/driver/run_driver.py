import subprocess, sys, os

os.chdir(r"i:\K\nyarl")
log_stderr = r"i:\K\nyarl\tests\driver\target\driver_stderr.log"
log_stdout = r"i:\K\nyarl\tests\driver\target\driver_stdout.log"

with open(log_stderr, "w", encoding="utf-8") as ferr, \
     open(log_stdout, "w", encoding="utf-8") as fout:
    proc = subprocess.Popen(
        ["cargo", "run", "--manifest-path", "tests/driver/Cargo.toml"],
        stdout=fout, stderr=ferr
    )
    proc.wait()
    print(f"EXIT_CODE={proc.returncode}")
