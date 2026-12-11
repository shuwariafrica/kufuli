#!/usr/bin/env bash
# Targets: bash 5 on CI's Ubuntu runner and a developer's host, with ShellCheck and shfmt. Runs both over every shell
# script under project/scripts, each configured by the repository's .shellcheckrc and .editorconfig, and fails when
# either reports. `release` is the organisation's common release script, linted where it is maintained.
set -euo pipefail
shopt -s inherit_errexit
unset CDPATH
[[ "${BASH_SOURCE@a}" == *a* ]] || {
  printf '%s: BASH_SOURCE is set by the environment\n' "$0" >&2
  exit 2
}

readonly EXIT_FINDINGS=1
readonly EXIT_USAGE=2
readonly EXIT_MISSING_TOOL=3

main() {
  if [[ $# -ne 0 ]]; then
    printf 'usage: %s\n' "$0" >&2
    exit "${EXIT_USAGE}"
  fi
  local tool
  for tool in shellcheck shfmt; do
    command -v "${tool}" >/dev/null || {
      printf 'lint-scripts.sh: %s not found\n' "${tool}" >&2
      exit "${EXIT_MISSING_TOOL}"
    }
  done
  local self root listing
  self=$(realpath -- "${BASH_SOURCE[0]}")
  root=$(cd -- "$(dirname -- "${self}")/../.." && pwd)
  cd -- "${root}"
  # shfmt finds a script by its extension or its shebang, so an extensionless one is found too.
  listing=$(shfmt -f project/scripts)
  local scripts
  mapfile -t scripts <<<"${listing}"

  local status=0
  shellcheck "${scripts[@]}" || status=${EXIT_FINDINGS}
  shfmt -d "${scripts[@]}" || status=${EXIT_FINDINGS}
  return "${status}"
}

if ! (return 0 2>/dev/null); then
  main "$@"
  exit
fi
