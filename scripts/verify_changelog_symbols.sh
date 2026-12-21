#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# CHANGELOG Symbol Inventory Verification (go-app-kit)
# Verifies that every package and exported symbol/function/struct named in
# CHANGELOG.md under '### Added' actually exists in the go-app-kit codebase.
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${ROOT_DIR}"

CHANGELOG_FILE="CHANGELOG.md"
if [ ! -f "$CHANGELOG_FILE" ]; then
    echo "❌ Error: $CHANGELOG_FILE not found."
    exit 1
fi

echo "🔍 Auditing CHANGELOG.md exported symbols against codebase..."

# Extract bullets strictly under '### Added' up to the next heading
ADDED_BULLETS=$(awk '/^### Added/{flag=1; next} /^###|^##/{flag=0} flag && /^[-*]/' "$CHANGELOG_FILE")

if [ -z "$ADDED_BULLETS" ]; then
    echo "⚠️  No bullets found under ### Added in $CHANGELOG_FILE"
    exit 0
fi

FAILED=0

# Whitelist of known non-symbol technical terms/acronyms appearing in bullets
WHITELIST="PostgreSQL|RFC|MIME|HMAC|SHA256|DDL|CSV|JSON|SQL|GST|GSTIN|PAN|Aadhaar|IFSC|INR|BOM|UTF8|API|UUID|CPU|RAM|HTTP|SMTP|PGRecorder|StreamWriter|ExportConfig|Compiler|InvoiceData|EmailMessage"

# Extract packages documented under '### Removed' to avoid auditing symbols of discontinued packages
# Preserve newlines (strip spaces/tabs/CR only) so multiple removed entries remain distinct lines.
REMOVED_PACKAGES=$(awk '/^### Removed/{flag=1; next} /^###|^##/{flag=0} flag && /^[-*]/' "$CHANGELOG_FILE" | sed -n -E 's/^[[:space:]]*[-*][[:space:]]*([^:]+):.*/\1/p' | tr -d '`' | tr -d ' \t\r')

# Extract package-scoped identifier tokens (<pkg>:<symbol>) explicitly documented under '### Removed'
# so historical '### Added' bullets remain valid for that package after N+2 symbol removals without
# suppressing missing-symbol checks on unrelated active packages.
REMOVED_SYMBOLS=$(awk '
    /^### Removed/{flag=1; next}
    /^###|^##/{flag=0}
    flag && /^[[:space:]]*[-*][[:space:]]*[^:]+:/ {
        line = $0
        sub(/^[[:space:]]*[-*][[:space:]]*/, "", line)
        pkg = line
        sub(/:.*/, "", pkg)
        gsub(/[`[:space:]]/, "", pkg)
        rest = line
        sub(/^[^:]*:/, "", rest)
        while (match(rest, /`[^`]+`/)) {
            tok = substr(rest, RSTART + 1, RLENGTH - 2)
            gsub(/\(\)/, "", tok)
            gsub(/,/, "", tok)
            if (tok ~ /^[A-Za-z_][A-Za-z0-9_]*$/) {
                print pkg ":" tok
            }
            rest = substr(rest, RSTART + RLENGTH)
        }
    }
' "$CHANGELOG_FILE" | sort -u || true)

while IFS= read -r bullet; do
    [ -z "$bullet" ] && continue
    echo "  -> Auditing bullet: $bullet"

    # Extract the package/prefix before ':' if present
    PREFIX=""
    if [[ "$bullet" =~ ^[[:space:]]*[-*][[:space:]]*([^:]+): ]]; then
        PREFIX="${BASH_REMATCH[1]}"
        PREFIX=$(echo "$PREFIX" | tr -d '`' | tr -d '[:space:]')
    fi
    
    # Skip auditing for packages that were explicitly documented as removed and no longer exist
    if [ -n "$PREFIX" ] && [ ! -d "$PREFIX" ] && echo "$REMOVED_PACKAGES" | grep -qxF "$PREFIX" 2>/dev/null; then
        echo "     ℹ️  Skipped removed package: '$PREFIX'"
        continue
    fi

    # Verify package directory exists and contains Go files
    if [ -n "$PREFIX" ]; then
        if [ ! -d "$PREFIX" ] || ! ls "$PREFIX"/*.go >/dev/null 2>&1; then
            echo "     ❌ Error: Package '$PREFIX' does not exist in repository or has no Go files"
            FAILED=1
        fi
    fi

    # 1. Check any backticked token: `SymbolName`
    # Extract tokens enclosed in backticks
    while IFS= read -r token; do
        [ -z "$token" ] && continue
        # Strip trailing parentheses or commas: e.g. "Func()" -> "Func"
        CLEAN_TOKEN=$(echo "$token" | sed -E 's/\(\)//g' | tr -d ',')
        
        # Skip if it's the package name itself
        if [ "$CLEAN_TOKEN" = "$PREFIX" ] || [ -d "$CLEAN_TOKEN" ]; then
            continue
        fi

        # Skip multi-word phrases (e.g. `SELECT FOR UPDATE SKIP LOCKED`)
        if [[ "$CLEAN_TOKEN" =~ [[:space:]] ]]; then
            continue
        fi

        # Skip non-identifier tokens (e.g. `=,+,-,@`)
        if ! [[ "$CLEAN_TOKEN" =~ ^[a-zA-Z_][a-zA-Z0-9_]*$ ]]; then
            continue
        fi

        # Skip version tokens (e.g. v0.1.0)
        if [[ "$CLEAN_TOKEN" =~ ^v[0-9]+ ]]; then
            continue
        fi

        # Skip whitelisted technical acronyms/words
        if echo "$CLEAN_TOKEN" | grep -qE "^($WHITELIST)$"; then
            echo "     ℹ️  Skipped whitelisted token: '$CLEAN_TOKEN'"
            continue
        fi

        # Check if symbol exists in Go code
        FOUND=0
        if [ -n "$PREFIX" ] && [ -d "$PREFIX" ]; then
            if git grep -qw "${CLEAN_TOKEN}" -- "$PREFIX/*.go" 2>/dev/null; then
                FOUND=1
            fi
        fi
        if [ "$FOUND" -eq 0 ]; then
            if git grep -qw "${CLEAN_TOKEN}" -- "*.go" 2>/dev/null; then
                FOUND=1
            fi
        fi

        if [ "$FOUND" -eq 1 ]; then
            echo "     ✅ Verified backticked symbol: '$CLEAN_TOKEN'"
        elif [ -n "$PREFIX" ] && [ -n "$REMOVED_SYMBOLS" ] && printf '%s\n' "$REMOVED_SYMBOLS" | grep -qxF "${PREFIX}:${CLEAN_TOKEN}" 2>/dev/null; then
            echo "     ℹ️  Skipped removed symbol for '${PREFIX}': '$CLEAN_TOKEN'"
        else
            echo "     ❌ Error: Exported symbol '$CLEAN_TOKEN' not found in codebase!"
            FAILED=1
        fi
    done < <(echo "$bullet" | grep -oE '`[^`]+`' | tr -d '`' || true)

    # 2. Check unbackticked CamelCase words like RenderWithChromiumEngine
    # Words with at least two uppercase letters and mixed case
    CAMEL_TOKENS=$(echo "$bullet" | grep -oE '\b[A-Z][a-z0-9]+[A-Z][a-zA-Z0-9]*\b' || true)
    for token in $CAMEL_TOKENS; do
        [ -z "$token" ] && continue
        # Skip whitelisted technical acronyms/words
        if echo "$token" | grep -qE "^($WHITELIST)$"; then
            continue
        fi
        
        # Check if symbol exists in codebase
        FOUND=0
        if [ -n "$PREFIX" ] && [ -d "$PREFIX" ]; then
            if git grep -qw "${token}" -- "$PREFIX/*.go" 2>/dev/null; then
                FOUND=1
            fi
        fi
        if [ "$FOUND" -eq 0 ]; then
            if git grep -qw "${token}" -- "*.go" 2>/dev/null; then
                FOUND=1
            fi
        fi

        if [ "$FOUND" -eq 1 ]; then
            echo "     ✅ Verified CamelCase symbol: '$token'"
        elif [ -n "$PREFIX" ] && [ -n "$REMOVED_SYMBOLS" ] && printf '%s\n' "$REMOVED_SYMBOLS" | grep -qxF "${PREFIX}:${token}" 2>/dev/null; then
            echo "     ℹ️  Skipped removed symbol for '${PREFIX}': '$token'"
        else
            echo "     ❌ Error: Exported symbol '$token' not found in codebase!"
            FAILED=1
        fi
    done

done <<< "$ADDED_BULLETS"

if [ "$FAILED" -ne 0 ]; then
    echo "❌ CHANGELOG symbol verification failed. One or more symbols/packages do not exist."
    exit 1
fi

echo "✅ All symbols in CHANGELOG ### Added successfully verified against codebase!"
exit 0
