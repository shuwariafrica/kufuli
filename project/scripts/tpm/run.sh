#!/usr/bin/env bash
# Targets: bash 5 on Linux, with swtpm, python3, sbt and tpm2-tss's runtime (libtss2-esys, -mu, -tctildr and the swtpm
# TCTI). Runs kufuli-tpm's TPM unit against two swtpm instances - this unit's TPM behind proxy.py, which records its
# command port, and another unit's - and, where /dev/tpmrm0 is not writable to this user, a decoy simulator on tpm2-tss's
# default port (2321 and 2322). Ports from TPM_PORT_BASE (23211): the base to base+3 for the two instances, base+10 and
# base+11 for the proxy. The build's own variables, KUFULI_RELEASE_GATE among them, pass through to sbt; nothing is
# left behind.
set -euo pipefail
shopt -s inherit_errexit
unset CDPATH
[[ "${BASH_SOURCE@a}" == *a* ]] || {
  printf '%s: BASH_SOURCE is set by the environment\n' "$0" >&2
  exit 2
}

readonly EXIT_USAGE=2
readonly EXIT_MISSING_TOOL=3
readonly EXIT_NOT_LISTENING=4

PIDS=()
WORK_DIR=""

cleanup() {
  local pid
  for pid in "${PIDS[@]}"; do
    kill "${pid}" 2>/dev/null || true # one that failed to start is already gone
    wait "${pid}" 2>/dev/null || true # a stopped process's status is its signal's
  done
  if [[ -n "${WORK_DIR}" ]]; then
    rm -rf -- "${WORK_DIR}"
  fi
}

# Waits up to ten seconds for a TCP port on this host to accept a connection.
listening() {
  local port=$1 what=$2
  if ! python3 -I -c 'import socket, sys, time
deadline = time.monotonic() + 10
while time.monotonic() < deadline:
    try:
        socket.create_connection(("127.0.0.1", int(sys.argv[1])), 0.2).close()
        sys.exit(0)
    except OSError:
        time.sleep(0.1)
sys.exit(1)' "${port}"; then
    printf 'run.sh: %s is not listening on port %s\n' "${what}" "${port}" >&2
    exit "${EXIT_NOT_LISTENING}"
  fi
}

# Starts a swtpm instance on a port and the control port after it, keeping its state in a directory of its own.
simulator() {
  local port=$1 state=$2
  mkdir -- "${state}"
  swtpm socket --tpm2 --tpmstate dir="${state}" --server type=tcp,port="${port}" --ctrl type=tcp,port=$((port + 1)) \
    --flags not-need-init,startup-clear &
  PIDS+=("$!")
}

main() {
  if [[ $# -ne 0 ]]; then
    printf 'usage: %s (no arguments; TPM_PORT_BASE sets the ports)\n' "$0" >&2
    exit "${EXIT_USAGE}"
  fi
  local base=${TPM_PORT_BASE:-23211}
  if [[ ! "${base}" =~ ^[0-9]+$ ]] || ((base < 1024 || base > 65524)); then
    printf 'run.sh: TPM_PORT_BASE must be a port from 1024 to 65524, not %s\n' "${base}" >&2
    exit "${EXIT_USAGE}"
  fi
  local tool
  for tool in swtpm python3 sbt; do
    command -v "${tool}" >/dev/null || {
      printf 'run.sh: %s not found\n' "${tool}" >&2
      exit "${EXIT_MISSING_TOOL}"
    }
  done
  local self here root
  self=$(realpath -- "${BASH_SOURCE[0]}")
  here=$(dirname -- "${self}")
  root=$(cd -- "${here}/../../.." && pwd)

  WORK_DIR=$(mktemp -d)
  trap '((BASHPID == '"${BASHPID}"')) && cleanup' EXIT
  simulator "${base}" "${WORK_DIR}/tpm-a"
  simulator $((base + 2)) "${WORK_DIR}/tpm-b"
  python3 -I "${here}/proxy.py" $((base + 10)) "${base}" "${WORK_DIR}/capture.bin" &
  PIDS+=("$!")
  local decoy=()
  if [[ ! -w /dev/tpmrm0 ]]; then
    simulator 2321 "${WORK_DIR}/tpm-decoy"
    listening 2321 "the decoy simulator"
    decoy=(TPM_DECOY=1)
  fi
  listening "${base}" "this unit's swtpm"
  listening $((base + 2)) "the other unit's swtpm"
  listening $((base + 10)) "the proxy"

  cd -- "${root}"
  env "${decoy[@]}" TPM_TCTI="swtpm:host=127.0.0.1,port=$((base + 10))" \
    TPM_TCTI_OTHER="swtpm:host=127.0.0.1,port=$((base + 2))" TPM_CAPTURE="${WORK_DIR}/capture.bin" \
    sbt --server "kufuli-tpmNative/Test/testOnly *"
}

if ! (return 0 2>/dev/null); then
  main "$@"
  exit
fi
