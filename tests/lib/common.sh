# Shared helpers for the Fortify tests (sourced)
PASS=0; FAIL=0; SKIP=0
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

ok()   { PASS=$((PASS + 1)); [[ -n "${VERBOSE:-}" ]] && echo "  ok    $1"; return 0; }
bad()  { FAIL=$((FAIL + 1)); echo "  FAIL  $1${2:+ — $2}"; }
skip() { SKIP=$((SKIP + 1)); echo "  skip  $1"; }
section() { echo "── $1${TIMES:+ [${SECONDS}s]}"; }

# yes_ "text" command...   passes when the command succeeds
yes_() { local t="$1"; shift; if "$@" >/tmp/.t.out 2>&1; then ok "$t"; else bad "$t" "rc=$? $(tail -c 200 /tmp/.t.out | tr '\n' ' ')"; fi; }
# no_ "text" command...    passes when the command fails
no_()  { local t="$1"; shift; if "$@" >/tmp/.t.out 2>&1; then bad "$t" "should have failed"; else ok "$t"; fi; }
# is "text" actual expected
is()   { if [[ "$2" == "$3" ]]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }
has()  { if [[ "$2" == *"$3"* ]]; then ok "$1"; else bad "$1" "'$3' not in: $(head -c 300 <<< "$2" | tr '\n' ' ')"; fi; }
hasnt(){ if [[ "$2" != *"$3"* ]]; then ok "$1"; else bad "$1" "unexpected '$3'"; fi; }

summary() {
    echo ""
    echo "$(basename "$0"): ${PASS} passed, ${FAIL} failed, ${SKIP} skipped"
    [[ $FAIL -eq 0 ]]
}

# These tests change the firewall, SSH and service configs of the machine they run on
require_sandbox() {
    if [[ "${FORTIFY_TEST_SANDBOX:-}" != "1" ]]; then
        echo "This test changes the firewall, SSH and system configs of this machine."
        echo "Run it in a throwaway VM or container only:  FORTIFY_TEST_SANDBOX=1 bash $0"
        exit 2
    fi
    [[ $EUID -eq 0 ]] || { echo "Must run as root"; exit 2; }
}

# Load the code under test into this shell
load_fortify() {
    export FORTIFY_DIR="${FORTIFY_DIR:-$ROOT}"
    local m
    for m in utils tui backup firewall loader scorer notify updater deployer; do source "$FORTIFY_DIR/core/$m.sh"; done
    load_modules
    set +e +u +o pipefail
}
