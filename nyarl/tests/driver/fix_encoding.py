#!/usr/bin/env python3
"""Fix scenarios.rs encoding: read as raw bytes, replace Chinese strings with English, write as UTF-8."""
import re
import os

path = r"I:\K\nyarl\tests\driver\src\scenarios.rs"
# Read raw bytes (original file is GBK-encoded garbled)
with open(path, "rb") as f:
    raw = f.read()

# Try to decode as utf-8 first, if fails, it's the garbled version
text = raw.decode("utf-8", errors="replace")

# Check if there are garbled chars (anything outside ASCII that looks like mojibake)
# Strategy: replace all non-ASCII literal characters in the source with ASCII equivalents
# The specific issue is Rust 2021 treating non-ASCII bytes after string literals as prefixes.

# Read line by line, find problematic lines, fix them
lines = text.split("\n")
fixed = []
for line in lines:
    # Check if line has garbled Chinese mojibake (non-ASCII)
    has_bad = any(ord(c) > 127 for c in line)
    if has_bad:
        # This is a comment or string containing mojibake
        # Replace comment lines (// ...)
        if "//!" in line:
            fixed.append("//! All test scenarios implementation")
        elif line.strip().startswith("//"):
            fixed.append("// " + line.strip().lstrip("/").strip())
        elif "test!" in line:
            # Extract the test name from the test! macro call
            # Pattern: test!(results, "SOMETEXT...", async {
            m = re.match(r'(\s*test!\s*\(results,\s*")([^"]*)(".*)', line)
            if m:
                prefix = m.group(1)
                old_name = m.group(2)
                suffix = m.group(3)
                # Replace non-ASCII with a clean English name
                clean = re.sub(r'[^\x20-\x7e]', '', old_name).strip()
                if not clean:
                    # Generate a placeholder
                    clean = "test scenario"
                fixed.append(f'{prefix}{clean}{suffix}')
            else:
                fixed.append(line)
        elif "format!" in line:
            m = re.match(r'(\s*.*format!\()("[^"]*")(.*)', line)
            if m:
                fmt_str = m.group(2)
                # Clean non-ASCII from format string
                clean = re.sub(r'[^\x20-\x7e]', '', fmt_str).strip('"')
                if not clean:
                    clean = "test #{}"
                fixed.append(line[:line.index('"')] + f'"{clean}"' + line[line.index('"')+len(fmt_str)-2:])
            else:
                fixed.append(line)
        elif 'println!' in line:
            m = re.match(r'(\s*println!\()("[^"]*")(.*)', line)
            if m:
                fmt_str = m.group(2)
                clean = re.sub(r'[^\x20-\x7e]', '', fmt_str).strip('"')
                if not clean:
                    clean = "=== test ==="
                fixed.append(line[:line.index('"')] + f'"{clean}"' + line[line.index('"')+len(fmt_str)-2:])
            else:
                fixed.append(line)
        else:
            # For any other line with non-ASCII, just strip non-ASCII
            fixed.append(''.join(c if ord(c) < 128 else '?' for c in line))
    else:
        fixed.append(line)

result = "\n".join(fixed)
with open(path, "w", encoding="utf-8") as f:
    f.write(result)

print(f"Fixed {path}, {len(lines)} lines processed")
