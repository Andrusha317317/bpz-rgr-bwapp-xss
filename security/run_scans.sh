#!/usr/bin/env bash
# Запуск SAST, SCA і пошуку секретів.
# Використання: security/run_scans.sh scans/before   (або scans/after)
# Потрібно: semgrep, retire (npm i -g retire), gitleaks.
set -u
export SEMGREP_ENABLE_VERSION_CHECK=0 SEMGREP_SEND_METRICS=off
OUT="${1:-scans/latest}"
RULES="${SEMGREP_RULES:-../semgrep-rules}"   # git clone https://github.com/semgrep/semgrep-rules
mkdir -p "$OUT"

# 1. SAST: власні правила під XSS + офіційні правила semgrep для PHP і JS у браузері
semgrep scan --metrics=off --quiet \
  --config security/semgrep-xss.yml \
  --config "$RULES/php/lang/security" \
  --config "$RULES/javascript/browser/security" \
  --json --output "$OUT/semgrep.json" app/
semgrep scan --metrics=off --quiet \
  --config security/semgrep-xss.yml \
  --sarif --output "$OUT/semgrep-xss.sarif" app/

# 2. SCA: JavaScript-бібліотеки, що лежать у застосунку
retire --path app/ --ignore "node_modules" --outputformat json --outputpath "$OUT/retire.json" || true

# 3. Секрети
gitleaks dir app/ --no-banner --report-format json --report-path "$OUT/gitleaks.json" \
  --exit-code 0 2>/dev/null || \
gitleaks detect --no-git --source app/ --report-format json --report-path "$OUT/gitleaks.json" --exit-code 0

python3 security/summarize.py "$OUT"
