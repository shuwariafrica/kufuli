#!/usr/bin/env bash
# Targets: bash 5 on CI's Linux runners and a developer's Linux host, with Docker where DOCKER_IMAGE is set. Runs sbt on
# the host, or inside DOCKER_IMAGE, so each Linux row's libc and link mode is one command in CI and locally:
#
#   DOCKER_IMAGE=shuwariafrica/alpine-jdk:25 KUFULI_STATIC_LINK=true \
#     ./project/scripts/run-sbt.sh "kufuli-testsNative/Test/testOnly *"
#
# SBT_PROPS, when set, is split on whitespace and put before sbt's arguments (a row's -D...=... flags). The container
# runs as the caller's user, so what it writes under the bind-mounted repository stays the caller's; HOME is a per-user
# directory under /tmp the sbt launcher can write to; the Coursier and sbt caches are bind-mounted from the host; the
# repository is mounted at its own host path, so target/ paths hold on both sides.
set -euo pipefail
shopt -s inherit_errexit
unset CDPATH

main() {
  local extra_args=()
  if [[ -n "${SBT_PROPS:-}" ]]; then
    read -ra extra_args <<<"${SBT_PROPS}"
  fi

  # --server: sbt-2 builds otherwise delegate to sbtn, whose runner scripts mis-detect musl
  # (OSTYPE "linux-gnu" checks) and hardcode a stale client version; the JVM path boots sbt.version.
  if [[ -z "${DOCKER_IMAGE:-}" ]]; then
    exec sbt --server "${extra_args[@]}" "$@"
  fi

  local uid gid
  uid=$(id -u)
  gid=$(id -g)
  mkdir -p "${HOME}/.cache/coursier" "${HOME}/.cache/sbt"
  local docker_args=(
    --rm
    --user "${uid}:${gid}"
    -v "${PWD}:${PWD}"
    -v "${HOME}/.cache/coursier:${HOME}/.cache/coursier"
    -v "${HOME}/.cache/sbt:${HOME}/.cache/sbt"
    -w "${PWD}"
    -e "HOME=/tmp/kufuli-sbt-${uid}"
    -e "COURSIER_CACHE=${HOME}/.cache/coursier"
    -e "SBT_LOCAL_CACHE=${HOME}/.cache/sbt"
  )
  local env_var
  for env_var in TERM CI SBT_OPTS KUFULI_STATIC_LINK KUFULI_RELEASE_GATE; do
    if [[ -n "${!env_var:-}" ]]; then
      docker_args+=(-e "${env_var}")
    fi
  done

  # sbt-version resolves the build version via git; safe.directory '*' clears git's
  # dubious-ownership guard on the bind-mounted repo (caller UID != container root).
  exec docker run "${docker_args[@]}" --entrypoint sh "${DOCKER_IMAGE}" -c \
    'mkdir -p "$HOME" && git config --global --add safe.directory "*" && exec sbt --server "$@"' \
    sh "${extra_args[@]}" "$@"
}

if ! (return 0 2>/dev/null); then
  main "$@"
  exit
fi
