#!/usr/bin/env bash
# Targets: bash 5 on CI's Linux runners, with Docker. Runs the TPM unit (run.sh) inside DOCKER_IMAGE, which ships
# neither swtpm nor tpm2-tss: the container installs them as root (apk on Alpine, dnf on Enterprise Linux), then runs
# the unit as the caller's user, so what it writes under the bind-mounted repository stays the caller's. Mounts, caches
# and the variables passed in are run-sbt.sh's.
set -euo pipefail
shopt -s inherit_errexit
unset CDPATH
[[ "${BASH_SOURCE@a}" == *a* ]] || {
  printf '%s: BASH_SOURCE is set by the environment\n' "$0" >&2
  exit 2
}

readonly EXIT_USAGE=2

# Runs as root in the container, under its sh; $1 and $2 are the caller's user and group.
# shellcheck disable=SC2016
# The expansions are the container shell's, not this script's.
readonly INSIDE='set -eu
if command -v apk >/dev/null; then
  apk add --no-cache bash python3 setpriv swtpm tpm2-tss-esys tpm2-tss-mu tpm2-tss-tctildr tpm2-tss-tcti-swtpm >/dev/null
else
  dnf -y -q install python3 swtpm tpm2-tss util-linux-core >/dev/null
fi
mkdir -p "$HOME"
chown "$1:$2" "$HOME"
exec setpriv --reuid="$1" --regid="$2" --clear-groups \
  sh -c "git config --global --add safe.directory \"*\" && exec project/scripts/tpm/run.sh"'

main() {
  if [[ $# -ne 0 ]]; then
    printf 'usage: DOCKER_IMAGE=<image> %s\n' "$0" >&2
    exit "${EXIT_USAGE}"
  fi
  if [[ -z "${DOCKER_IMAGE:-}" ]]; then
    printf 'in-container.sh: DOCKER_IMAGE names the image the unit runs in\n' >&2
    exit "${EXIT_USAGE}"
  fi
  local self root uid gid
  self=$(realpath -- "${BASH_SOURCE[0]}")
  root=$(cd -- "$(dirname -- "${self}")/../../.." && pwd)
  uid=$(id -u)
  gid=$(id -g)
  mkdir -p "${HOME}/.cache/coursier" "${HOME}/.cache/sbt"
  local docker_args=(
    --rm
    --user 0:0
    -v "${root}:${root}"
    -v "${HOME}/.cache/coursier:${HOME}/.cache/coursier"
    -v "${HOME}/.cache/sbt:${HOME}/.cache/sbt"
    -w "${root}"
    -e "HOME=/tmp/kufuli-sbt-${uid}"
    -e "COURSIER_CACHE=${HOME}/.cache/coursier"
    -e "SBT_LOCAL_CACHE=${HOME}/.cache/sbt"
  )
  local env_var
  for env_var in TERM CI SBT_OPTS KUFULI_RELEASE_GATE TPM_PORT_BASE; do
    if [[ -n "${!env_var:-}" ]]; then
      docker_args+=(-e "${env_var}")
    fi
  done
  exec docker run "${docker_args[@]}" --entrypoint sh "${DOCKER_IMAGE}" -c "${INSIDE}" sh "${uid}" "${gid}"
}

if ! (return 0 2>/dev/null); then
  main "$@"
  exit
fi
