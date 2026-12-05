#!/usr/bin/env bash
# Nightly security scan — full scans on active projects; activity-only check on stale ones.
# Installed in crontab: 13 2 * * * bash ~/.config/git/security/nightly_scan.sh
#
# Active projects: full Bandit + Semgrep + SBOM/Grype + npm audit every night.
# Stale projects: skipped unless they have commits since the last scan run,
#                 in which case a macOS notification prompts you to trigger a manual scan.
#
# To activate a stale project: add its directory name to ACTIVE_PROJECTS below.
# To suppress stale-project notifications: add name to STALE_QUIET below.
set -euo pipefail
# cron starts with PATH=/usr/bin:/bin, where none of the scanners live (until 29 Nov 2026
# every tool was "not installed" and only npm's absence was reported).
export PATH="/opt/homebrew/bin:/Library/Frameworks/Python.framework/Versions/3.13/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
HARNESS_DIR="${SECURITY_HARNESS_DIR:-$HOME/source/Claude-code/security-harness}"
DAST_OVERDUE_DAYS=8   # alert if any app has gone this long without a DAST report

LOG_DIR="$HOME/.local/logs"
mkdir -p "$LOG_DIR"
LOG="$LOG_DIR/security-scan.log"
TIMESTAMP=$(date '+%Y-%m-%d %H:%M:%S')
TOTAL_FAILURES=0
VULN_WARNINGS=0     # medium/low CVEs (not a FAIL, but you still get told)
TOTAL_OUTDATED=0    # scanners or rule sets behind their latest release
MISSED=""           # set when the previous run is more than 36 h old

# Write to the log once (cron already redirects stdout to the same file); echo to a terminal too.
log()   { echo "$1" >> "$LOG"; if [ -t 1 ]; then echo "$1"; fi; }
pass()  { log "[PASS] $1"; }
fail()  { log "[FAIL] $1"; TOTAL_FAILURES=$((TOTAL_FAILURES+1)); }
warn()  { log "[WARN] $1"; }
outdated() { log "[OUTDATED] $1"; TOTAL_OUTDATED=$((TOTAL_OUTDATED+1)); }
header(){ log ""; log "=== $1 ==="; }

# Missed nights: cron does not run while the Mac is off, and nothing else would notice.
# Read the previous run's timestamp before this run writes its own header.
LAST_RUN=$(grep -oE 'Nightly Security Scan — [0-9-]+ [0-9:]+' "$LOG" 2>/dev/null | tail -1 | sed 's/.*— //' || true)
if [ -n "$LAST_RUN" ]; then
    LAST_EPOCH=$(date -j -f '%Y-%m-%d %H:%M:%S' "$LAST_RUN" +%s 2>/dev/null || echo 0)
    AGE_H=$(( ($(date +%s) - LAST_EPOCH) / 3600 ))
    [ "$AGE_H" -gt 36 ] && MISSED="previous scan was ${AGE_H}h ago ($LAST_RUN)"
fi

# version_lt A B: true when version A is older than B (ignores a leading "v").
version_lt() {
    local a="${1#v}" b="${2#v}"
    [ -n "$a" ] && [ -n "$b" ] && [ "$a" != "$b" ] && \
        [ "$(printf '%s\n%s\n' "$a" "$b" | sort -t. -k1,1n -k2,2n -k3,3n | head -1)" = "$a" ]
}
# Latest release tag of a GitHub repo (anonymous API, no account details sent).
latest_github() { curl -fsS --max-time 15 "https://api.github.com/repos/$1/releases/latest" 2>/dev/null \
    | python3 -c 'import json,sys; print(json.load(sys.stdin).get("tag_name",""))' 2>/dev/null || true; }

log ""
log "╔══════════════════════════════════════════════════╗"
log "║  Nightly Security Scan — $TIMESTAMP  ║"
log "╚══════════════════════════════════════════════════╝"

# ─── Active projects — full scan every night ──────────────────────────────────
# Add a project's directory name here to include it in the nightly full scan.
ACTIVE_PROJECTS=(
    "trading-intelligence"
    "forex-trade"
    "pokemon-tracker"
    "market-data-platform"
    "api-gateway"
    "security-harness"
)

# ─── Auto-discover all project repos ─────────────────────────────────────────
SEARCH_ROOTS="${SECURITY_SCAN_ROOTS:-$HOME/source/Claude-code}"

ACTIVE_REPOS=()
STALE_REPOS=()
while IFS= read -r gitdir; do
    repo="$(dirname "$gitdir")"
    name="$(basename "$repo")"
    # Include if it has Python or npm dependencies
    if [ -f "$repo/requirements.txt" ] || [ -f "$repo/backend/requirements.txt" ] || \
       [ -f "$repo/app/requirements.txt" ] || [ -f "$repo/package.json" ] || \
       [ -f "$repo/frontend/package.json" ] || [ -f "$repo/interface/web/frontend/package.json" ]; then
        # Bucket into active vs stale
        is_active=0
        for ap in "${ACTIVE_PROJECTS[@]}"; do
            [ "$name" = "$ap" ] && is_active=1 && break
        done
        if [ "$is_active" -eq 1 ]; then
            ACTIVE_REPOS+=("$repo")
        else
            STALE_REPOS+=("$repo")
        fi
    fi
done < <(find $SEARCH_ROOTS -maxdepth 3 -name ".git" -type d 2>/dev/null | sort)

if [ ${#ACTIVE_REPOS[@]} -eq 0 ]; then
    log "No active projects found under $SEARCH_ROOTS — check ACTIVE_PROJECTS list"
    exit 1
fi

log "Active (full scan): ${#ACTIVE_REPOS[@]}"
for r in "${ACTIVE_REPOS[@]}"; do log "  · $(basename "$r")"; done
if [ ${#STALE_REPOS[@]} -gt 0 ]; then
    log "Stale (activity-watch only): ${#STALE_REPOS[@]}"
    for r in "${STALE_REPOS[@]}"; do log "  · $(basename "$r")"; done
fi
[ -n "$MISSED" ] && warn "Missed run(s): $MISSED"

# ─── Scanner upkeep — rules refreshed, tools checked against latest releases ──
# Rule sets update automatically (they are data, signed/published by the vendors).
# Tool binaries are only REPORTED as outdated: each upgrade is vetted before install.
header "Scanner upkeep"
if command -v grype &>/dev/null; then
    if grype db update >/dev/null 2>&1; then
        pass "Grype vulnerability DB: $(grype db status 2>/dev/null | awk '/^Built/{print "built " $2}')"
    else
        fail "Grype vulnerability DB: update failed (scans may miss new CVEs)"
    fi
fi
# Semgrep: --config=auto pulls the current registry rules on every run (nothing to do).
NUCLEI_STAMP="$LOG_DIR/.nuclei-templates-updated"
if command -v nuclei &>/dev/null; then
    if [ -n "$(find "$NUCLEI_STAMP" -mtime -7 2>/dev/null)" ]; then
        pass "Nuclei templates: updated within 7 days"
    elif nuclei -update-templates -silent >/dev/null 2>&1; then
        touch "$NUCLEI_STAMP"
        pass "Nuclei templates: updated ($(nuclei -templates-version 2>&1 | grep -oE 'v[0-9.]+' | tail -1))"
    else
        fail "Nuclei templates: weekly update failed"
    fi
fi

check_tool() {  # name installed latest
    if [ -z "$3" ]; then warn "$1: could not look up the latest release"
    elif version_lt "$2" "$3"; then outdated "$1 ${2#v} -> ${3#v} available"
    else pass "$1 ${2#v}: current"; fi
}
command -v grype  &>/dev/null && check_tool grype  "$(grype version 2>/dev/null | awk '/^Version:/{print $2}')" "$(latest_github anchore/grype)"
command -v nuclei &>/dev/null && check_tool nuclei "$(nuclei -version 2>&1 | grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+' | head -1)" "$(latest_github projectdiscovery/nuclei)"
ZAP_JAR=$(ls "$HOME"/.local/share/zap/zap-*.jar 2>/dev/null | head -1 || true)
[ -n "$ZAP_JAR" ] && check_tool "OWASP ZAP" "$(basename "$ZAP_JAR" .jar | sed 's/^zap-//')" "$(latest_github zaproxy/zaproxy)"
PIP_OUTDATED=$(python3 -m pip list --outdated --format=json 2>/dev/null | python3 -c '
import json, sys
tools = {"bandit", "cyclonedx-bom", "pip-audit"}
for p in json.load(sys.stdin):
    if p["name"].lower() in tools:
        print(p["name"], p["version"], p["latest_version"])' 2>/dev/null || true)
if [ -n "$PIP_OUTDATED" ]; then
    while read -r name have want; do outdated "$name $have -> $want available"; done <<< "$PIP_OUTDATED"
else
    pass "bandit / cyclonedx-bom / pip-audit: current"
fi
# Semgrep is a Homebrew formula (isolated deps) since 5 Dec 2026: as a pip package in the
# shared Python it pinned OpenTelemetry/peewee and held back the apps' fastapi.
if command -v brew &>/dev/null && brew list --versions semgrep &>/dev/null; then
    check_tool semgrep "$(brew list --versions semgrep | awk '{print $2}')" \
        "$(brew info --json=v2 semgrep 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["formulae"][0]["versions"]["stable"])' 2>/dev/null)"
elif python3 -m pip show semgrep &>/dev/null; then
    warn "Semgrep is installed with pip in the shared Python again; use: brew install semgrep"
fi

# ─── Helper: run full scan on a single repo ───────────────────────────────────
scan_repo() {
    local REPO="$1"
    local PROJECT="$(basename "$REPO")"
    header "$PROJECT"

    # Detect requirements file
    local REQ_FILE=""
    for f in "$REPO/requirements.txt" "$REPO/backend/requirements.txt" \
              "$REPO/app/requirements.txt" "$REPO/src/requirements.txt"; do
        [ -f "$f" ] && REQ_FILE="$f" && break
    done

    # Detect frontend
    local FRONTEND=""
    for d in "$REPO/frontend" "$REPO/interface/web/frontend" \
              "$REPO/client" "$REPO/web" "$REPO/ui"; do
        [ -f "$d/package.json" ] && FRONTEND="$d" && break
    done

    # Build Bandit exclude list
    local BANDIT_EXCLUDE="$REPO/dist,$REPO/build,$REPO/.sbom"
    for venv in "$REPO/.venv" "$REPO/venv" "$REPO/backend/.venv" "$REPO/backend/venv"; do
        [ -d "$venv" ] && BANDIT_EXCLUDE="$BANDIT_EXCLUDE,$venv"
    done
    for nd in "$REPO/node_modules" "$REPO/frontend/node_modules" \
              "$REPO/interface/web/frontend/node_modules"; do
        [ -d "$nd" ] && BANDIT_EXCLUDE="$BANDIT_EXCLUDE,$nd"
    done

    local SBOM_DIR="$REPO/.sbom"
    mkdir -p "$SBOM_DIR"

    # 1. Bandit
    if [ -n "$REQ_FILE" ] && command -v bandit &>/dev/null; then
        local BANDIT_OUT
        BANDIT_OUT=$(bandit -r "$REPO" --exclude "$BANDIT_EXCLUDE" -ll -q 2>&1 || true)
        local COUNT
        COUNT=$(echo "$BANDIT_OUT" | grep -c ">> Issue:" || true)
        if [ "$COUNT" -gt 0 ]; then
            fail "[$PROJECT] Bandit: $COUNT issue(s)"
            echo "$BANDIT_OUT" | grep -A2 ">> Issue:" | head -30 >> "$LOG"
        else
            pass "[$PROJECT] Bandit: clean"
        fi
    else
        warn "[$PROJECT] Bandit: skipped (no requirements.txt or bandit not installed)"
    fi

    # 2. Semgrep
    if command -v semgrep &>/dev/null; then
        local SEMGREP_EXIT=0
        semgrep --config=auto --error "$REPO" \
            --exclude .venv --exclude venv \
            --exclude backend/.venv --exclude backend/venv \
            --exclude node_modules --exclude dist --exclude build \
            --quiet >> "$LOG" 2>&1 || SEMGREP_EXIT=$?
        if [ "$SEMGREP_EXIT" -ne 0 ]; then
            fail "[$PROJECT] Semgrep: findings detected"
        else
            pass "[$PROJECT] Semgrep: clean"
        fi
    else
        warn "[$PROJECT] Semgrep: not installed"
    fi

    # 3. SBOM + Grype
    if command -v cyclonedx-py &>/dev/null && command -v grype &>/dev/null; then
        if [ -n "$REQ_FILE" ]; then
            cyclonedx-py requirements --of JSON \
                -o "$SBOM_DIR/python-sbom.json" "$REQ_FILE" 2>/dev/null || true

            if [ -f "$SBOM_DIR/python-sbom.json" ]; then
                local GRYPE_OUT
                GRYPE_OUT=$(grype "sbom:$SBOM_DIR/python-sbom.json" --output table 2>&1 || true)
                local HIGH
                HIGH=$(echo "$GRYPE_OUT" | grep -cE "High|Critical" || true)
                local MED
                MED=$(echo "$GRYPE_OUT" | grep -cE " (Medium|Low) " || true)
                if [ "$HIGH" -gt 0 ]; then
                    fail "[$PROJECT] Grype Python: $HIGH HIGH/CRITICAL CVE(s)"
                    echo "$GRYPE_OUT" | grep -E "High|Critical" >> "$LOG"
                elif [ "$MED" -gt 0 ]; then
                    warn "[$PROJECT] Grype Python: $MED medium/low CVE(s) — fix versions below"
                    VULN_WARNINGS=$((VULN_WARNINGS+MED))
                else
                    pass "[$PROJECT] Grype Python: clean"
                fi
                # Patch list: package, installed, fixed-in, advisory (pin these in requirements)
                echo "$GRYPE_OUT" | awk 'NR>1 && $3 ~ /[0-9]/ {print "    FIX " $1 " " $2 " -> " $3 "  (" $5 ", " $6 ")"}' | sort -u >> "$LOG"
            fi
        fi

        if [ -n "$FRONTEND" ] && [ -f "$FRONTEND/package.json" ]; then
            # npm sbom refuses a lockfile whose optional, other-platform packages are not
            # installed (pokemon: Tailwind's wasm32 build) — retry without optional ones.
            if (cd "$FRONTEND" && { npm sbom --sbom-format cyclonedx --package-lock-only \
                    > "$SBOM_DIR/npm-sbom.json" 2>/dev/null || \
                  npm sbom --sbom-format cyclonedx --package-lock-only --omit optional \
                    > "$SBOM_DIR/npm-sbom.json" 2>/dev/null; }); then
                local GRYPE_NPM
                GRYPE_NPM=$(grype "sbom:$SBOM_DIR/npm-sbom.json" --output table 2>&1 || true)
                local NPM_HIGH
                NPM_HIGH=$(echo "$GRYPE_NPM" | grep -cE "High|Critical" || true)
                if [ "$NPM_HIGH" -gt 0 ]; then
                    fail "[$PROJECT] Grype npm: $NPM_HIGH CVE(s)"
                    echo "$GRYPE_NPM" | grep -E "High|Critical" >> "$LOG"
                else
                    pass "[$PROJECT] Grype npm: clean"
                fi
            else
                fail "[$PROJECT] Grype npm: could not build the npm SBOM (scan skipped)"
            fi
        fi
    else
        warn "[$PROJECT] SBOM scan: cyclonedx-py or grype not installed"
    fi

    # 4. npm audit
    if [ -n "$FRONTEND" ] && [ -f "$FRONTEND/package.json" ]; then
        local NPM_EXIT=0
        (cd "$FRONTEND" && npm audit --audit-level=high >> "$LOG" 2>&1) || NPM_EXIT=$?
        if [ "$NPM_EXIT" -ne 0 ]; then
            fail "[$PROJECT] npm audit: high/critical vulnerabilities"
        else
            pass "[$PROJECT] npm audit: clean"
        fi
    fi
}

# ─── Full scan: active projects ───────────────────────────────────────────────
for REPO in "${ACTIVE_REPOS[@]}"; do
    scan_repo "$REPO"
done

# ─── Installed Python environments — what actually runs ───────────────────────
# BEGIN installed-env audit
# The SBOM step reads requirements files, so it never saw indirect packages or leftovers
# nobody declares: on 6 Dec 2026 pip-audit found ~265 CVEs (pillow, nltk, socketio...)
# while Dependabot and Grype both reported 0. This audits each environment's
# site-packages. It only reports (with the fixed version); upgrades are tested first.
SYS_PY="/Library/Frameworks/Python.framework/Versions/3.13/bin/python3"
header "Installed Python environments"
if [ "$(command -v python3)" != "$SYS_PY" ]; then
    # 5 Dec 2026: brew install semgrep linked Homebrew's python3 ahead of this one.
    warn "python3 now resolves to $(command -v python3), not $SYS_PY (a Homebrew link?)"
fi
audit_env() {  # label python-executable
    local label="$1" py="$2" site out rc
    site=$("$py" -c 'import site; print(site.getsitepackages()[0])' 2>/dev/null) \
        || { warn "[$label] could not read its site-packages"; return; }
    out=$("$SYS_PY" -m pip_audit --progress-spinner off --path "$site" 2>&1); rc=$?
    if [ "$rc" -eq 0 ]; then
        pass "[$label] installed packages: no known vulnerabilities"
    elif echo "$out" | grep -qE "Found [0-9]+ known vulnerabilit"; then
        fail "[$label] installed packages: $(echo "$out" | grep -oE 'Found [0-9]+ known vulnerabilit[a-z]+ in [0-9]+ packages?')"
        # One line per package: the highest fixed version clears all of its advisories.
        echo "$out" | awk '$3 ~ /^(PYSEC|CVE|GHSA)-/ {print "    FIX " $1 " " $2 " -> " ($4 == "" ? "(no fix yet)" : $4)}' \
            | sort -k2,2 -k5,5V | awk '{last[$2]=$0} END {for (p in last) print last[p]}' | sort >> "$LOG"
    else
        warn "[$label] pip-audit did not complete: $(echo "$out" | tail -1)"
    fi
}
audit_env "system Python" "$SYS_PY"
for REPO in "${ACTIVE_REPOS[@]}"; do
    for venv in .venv venv backend/.venv backend/venv; do
        [ -x "$REPO/$venv/bin/python" ] && audit_env "$(basename "$REPO")/$venv" "$REPO/$venv/bin/python"
    done
done
# END installed-env audit

# ─── DAST rotation (security-harness, safe mode, one app per night) ───────────
# Each night the app whose newest DAST report is oldest gets a DEEP scan (passive ZAP +
# Nuclei standard, CVE and tech templates; up to 3 h). With N apps, each is fully scanned
# every N nights, and no night runs for more than one app's deep scan. Missed nights just
# push the rotation back; an app with no report for DAST_OVERDUE_DAYS raises an alert.
newest_report() {  # prints the newest report folder name for a target, or nothing
    ls -1 "$HARNESS_DIR/reports/$1" 2>/dev/null | grep -E '^[0-9]{8}T[0-9]{6}Z$' | sort | tail -1 || true
}
if [ -x "$HARNESS_DIR/scripts/weekly_dast.sh" ]; then
    header "DAST (nightly rotation, deep)"
    NEXT_TARGET=""; NEXT_STAMP="99999999T999999Z"
    for t in "$HARNESS_DIR"/targets/*.yaml; do
        name=$(basename "$t" .yaml); stamp=$(newest_report "$name"); stamp=${stamp:-00000000T000000Z}
        if [[ "$stamp" < "$NEXT_STAMP" ]]; then NEXT_TARGET=$name; NEXT_STAMP=$stamp; fi
    done
    if [ -n "$NEXT_TARGET" ]; then
        log "Tonight: $NEXT_TARGET (last report $NEXT_STAMP)"
        DAST_OUT=$("$HARNESS_DIR/scripts/weekly_dast.sh" --deep "$NEXT_TARGET" 2>&1) && DAST_RC=0 || DAST_RC=$?
        while IFS= read -r line; do
            case "$line" in
                "[FAIL]"*) fail "${line#\[FAIL\] }" ;;
                "[PASS]"*) pass "${line#\[PASS\] }" ;;
                "[WARN]"*) warn "${line#\[WARN\] }" ;;
                *) [ -n "$line" ] && log "$line" ;;
            esac
        done <<< "$DAST_OUT"
    fi
    # Overdue check across every app (after tonight's run).
    CUTOFF=$(date -u -v-"${DAST_OVERDUE_DAYS}"d '+%Y%m%dT%H%M%SZ')
    for t in "$HARNESS_DIR"/targets/*.yaml; do
        name=$(basename "$t" .yaml); stamp=$(newest_report "$name")
        if [ -z "$stamp" ] || [[ "$stamp" < "$CUTOFF" ]]; then
            fail "DAST $name: no report in $DAST_OVERDUE_DAYS days (last: ${stamp:-never})"
        fi
    done
else
    warn "DAST: $HARNESS_DIR/scripts/weekly_dast.sh not found"
fi

# ─── Activity watch: stale projects ──────────────────────────────────────────
# If a stale project has commits since the last scan run, notify the user.
# No scan is run — just a prompt to trigger one manually when ready.
STALE_CHANGED=()
for REPO in ${STALE_REPOS[@]+"${STALE_REPOS[@]}"}; do
    PROJECT="$(basename "$REPO")"
    # Commits in the last 24 h (matches nightly cadence)
    RECENT=$(git -C "$REPO" log --oneline --since="24 hours ago" 2>/dev/null | wc -l | tr -d ' ')
    if [ "$RECENT" -gt 0 ]; then
        STALE_CHANGED+=("$PROJECT ($RECENT commit(s))")
        log "[STALE-CHANGED] $PROJECT: $RECENT new commit(s) — security scan not yet run"
    fi
done

# ─── Summary ──────────────────────────────────────────────────────────────────
log ""
log "════════════════════════════════════════════════════"
PARTS=()
[ "$TOTAL_FAILURES" -gt 0 ] && PARTS+=("$TOTAL_FAILURES failed")
[ "$VULN_WARNINGS" -gt 0 ]  && PARTS+=("$VULN_WARNINGS medium/low vuln(s)")
[ "$TOTAL_OUTDATED" -gt 0 ] && PARTS+=("$TOTAL_OUTDATED scanner(s) outdated")
[ -n "$MISSED" ]            && PARTS+=("missed run")
if [ ${#PARTS[@]} -eq 0 ]; then
    log "[OK] All active projects clean, scanners current — $TIMESTAMP"
else
    SUMMARY=$(printf "%s, " ${PARTS[@]+"${PARTS[@]}"} | sed 's/, $//')
    log "[ALERT] $SUMMARY — see $LOG"
    osascript -e "display notification \"$SUMMARY — details in ~/.local/logs/security-scan.log\" with title \"Nightly Security Scan\" sound name \"Basso\"" 2>/dev/null || true
fi

if [ ${#STALE_CHANGED[@]} -gt 0 ]; then
    STALE_LIST=$(printf "%s, " "${STALE_CHANGED[@]}" | sed 's/, $//')
    log "[INFO] Stale projects with recent commits: $STALE_LIST"
    osascript -e "display notification \"${STALE_LIST} — want to run a security scan? Open Claude Code and ask.\" with title \"Stale Project Activity\" sound name \"Blow\"" 2>/dev/null || true
fi
