"""Check expected scaffold and local Markdown file links (not external URLs)."""
from pathlib import Path
import re
import sys

root = Path(__file__).resolve().parents[1]
required = ["README.md", "LICENSE", "SECURITY.md", "CONTRIBUTING.md", "AGENTS.md",
            "docs/CHARTER.md", "docs/THREAT_MODEL.md", "docs/ROADMAP.md", "docs/GETTING-STARTED.md",
            "research/SOURCES.md", "research/CANDIDATES.md", "research/DEPENDENCIES.md",
            "protocol/README.md", "migration/README.md", "wallet/README.md", "formal/README.md",
            "security/README.md", "benchmarks/README.md", "experiments/README.md",
            "bip/README.md", "whitepaper/README.md", ".github/workflows/bootstrap.yml"]
errors = [f"Missing: {p}" for p in required if not (root / p).is_file()]
for file in root.rglob('*.md'):
    if '.git' in file.parts:
        continue
    for target in re.findall(r'\[[^\]]+\]\(([^)]+)\)', file.read_text(encoding='utf-8')):
        if target.startswith(('https://', 'http://', 'mailto:', '#')):
            continue
        if not (file.parent / target.split('#', 1)[0]).exists():
            errors.append(f"{file.relative_to(root)}: missing link {target}")
if errors:
    print('\n'.join(errors), file=sys.stderr)
    sys.exit(1)
print(f"Scaffold OK: {len(required)} required files and local Markdown links checked.")
