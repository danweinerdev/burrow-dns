#!/usr/bin/env bash
# claude-container.sh — spawn a podman Rust dev container for this repo and
# launch Claude Code in it.
#
# Usage:
#   ./claude-container.sh                # build (if needed) + launch claude in the repo
#   ./claude-container.sh shell          # drop into bash instead of claude
#   ./claude-container.sh -- cargo test  # run an arbitrary command in the container
#   ./claude-container.sh --rebuild      # force-rebuild the image
#
# The image (tools/claude/Containerfile) carries a stable Rust toolchain
# (rustfmt, clippy, rust-src, rust-analyzer, llvm-tools), cargo-nextest /
# cargo-audit / cargo-deny / cargo-edit, the code-graph MCP server + plugin and
# the ai-development (aid) plugin + CLI.
#
# The repo is mounted at its own host path, so the container's working
# directory and every absolute path match the host's.
#
# Cache layout (host -> container):
#   ./.cache/cargo   -> /cache/cargo   (CARGO_HOME: registry, git, installed bins)
#   ./.cache/target  -> /cache/target  (CARGO_TARGET_DIR: build outputs)
#
# Overridable via $CLAUDE_DEV_CACHE_DIR (defaults to ./.cache next to this
# script) and $CLAUDE_DEV_IMAGE (defaults to <repo>-claude-dev:latest).

set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONTAINERFILE="${REPO_DIR}/tools/claude/Containerfile"

# Repo directory name sanitised to the charset image tags / hostnames accept.
SLUG="$(basename "${REPO_DIR}")"
SLUG="${SLUG,,}"
SLUG="${SLUG//[^a-z0-9]/-}"
while [[ "${SLUG}" == *--* ]]; do SLUG="${SLUG//--/-}"; done
SLUG="${SLUG#-}"
SLUG="${SLUG%-}"
SLUG="${SLUG:-rust}"

IMAGE="${CLAUDE_DEV_IMAGE:-${SLUG}-claude-dev:latest}"
CONTAINER_BASE="${SLUG}-dev"

# Default launch loads both baked-in plugins via --plugin-dir (no install step,
# no writes under the bind-mounted ~/.claude). `shell` and `-- <cmd>` bypass it.
DEFAULT_CMD=(claude --plugin-dir /opt/code-graph-plugin/plugin --plugin-dir /opt/aid-plugin)

# Mirror the host username + home path so absolute paths in e.g. ~/.ssh/config
# keep working.
HOST_USER="$(id -un)"
CONTAINER_HOME="/home/${HOST_USER}"

# Persist Claude Code state: ~/.claude (memory, projects, settings) and
# ~/.claude.json (sessions, auth, project index). Touch the json so podman
# bind-mounts a file, not a root-owned dir.
mkdir -p "${HOME}/.claude"
[[ -e "${HOME}/.claude.json" ]] || : > "${HOME}/.claude.json"
MOUNTS=(
    -v "${REPO_DIR}:${REPO_DIR}"
    -v "${HOME}/.claude:${CONTAINER_HOME}/.claude"
    -v "${HOME}/.claude.json:${CONTAINER_HOME}/.claude.json"
)

# Git identity/aliases (read-only).
[[ -f "${HOME}/.gitconfig" ]] && MOUNTS+=(-v "${HOME}/.gitconfig:${CONTAINER_HOME}/.gitconfig:ro")

# Forward the SSH agent, plus ssh config / known_hosts read-only; private keys
# stay on the host.
ENV_FLAGS=(-e TERM -e COLORTERM -e ANTHROPIC_API_KEY -e CLAUDE_CODE_OAUTH_TOKEN)
if [[ -n "${SSH_AUTH_SOCK:-}" && -S "${SSH_AUTH_SOCK}" ]]; then
    MOUNTS+=(-v "${SSH_AUTH_SOCK}:/run/host-ssh-agent.sock")
    ENV_FLAGS+=(-e "SSH_AUTH_SOCK=/run/host-ssh-agent.sock")
fi
[[ -f "${HOME}/.ssh/config" ]] && MOUNTS+=(-v "${HOME}/.ssh/config:${CONTAINER_HOME}/.ssh/config:ro")
[[ -f "${HOME}/.ssh/known_hosts" ]] && MOUNTS+=(-v "${HOME}/.ssh/known_hosts:${CONTAINER_HOME}/.ssh/known_hosts:ro")

# Linked git worktree: the shared common dir lives outside the repo, so mount
# it at the same absolute path for git to work inside the container.
if GIT_COMMON_DIR="$(git -C "${REPO_DIR}" rev-parse --git-common-dir 2>/dev/null)"; then
    case "${GIT_COMMON_DIR}" in
        /*) : ;;
        *)  GIT_COMMON_DIR="${REPO_DIR}/${GIT_COMMON_DIR}" ;;
    esac
    GIT_COMMON_DIR="$(cd "${GIT_COMMON_DIR}" && pwd)"
    if [[ "${GIT_COMMON_DIR}/" != "${REPO_DIR}/"* ]]; then
        echo ">>> Linked worktree detected; mounting git common dir ${GIT_COMMON_DIR}"
        MOUNTS+=(-v "${GIT_COMMON_DIR}:${GIT_COMMON_DIR}")
    fi
fi

# Cargo state on the host so it survives image rebuilds. Pre-create the leaf
# dirs so podman doesn't make them root-owned.
CACHE_DIR="${CLAUDE_DEV_CACHE_DIR:-${REPO_DIR}/.cache}"
mkdir -p "${CACHE_DIR}/cargo" "${CACHE_DIR}/target"
echo ">>> Cache dir ${CACHE_DIR}"
MOUNTS+=(
    -v "${CACHE_DIR}/cargo:/cache/cargo"
    -v "${CACHE_DIR}/target:/cache/target"
)

REBUILD=0
if [[ "${1:-}" == "--rebuild" ]]; then
    REBUILD=1
    shift
fi

if [[ ${REBUILD} -eq 1 ]] || ! podman image exists "${IMAGE}"; then
    BUILD_CONTEXT="$(dirname "${CONTAINERFILE}")"
    echo ">>> Building ${IMAGE} from ${CONTAINERFILE}"
    # --squash-all collapses the final image to one layer (the chown/chmod over
    # /opt/rust would otherwise duplicate the toolchain); the builder stage
    # still caches across rebuilds.
    podman build \
        --squash-all \
        --build-arg "USER_UID=$(id -u)" \
        --build-arg "USER_GID=$(id -g)" \
        --build-arg "USERNAME=${HOST_USER}" \
        -t "${IMAGE}" \
        -f "${CONTAINERFILE}" \
        "${BUILD_CONTEXT}"
fi

CMD=("${DEFAULT_CMD[@]}")
if [[ $# -gt 0 ]]; then
    case "$1" in
        shell) CMD=(bash -l) ;;
        --)    shift; CMD=("$@") ;;
        *)     CMD=("$@") ;;
    esac
fi

# TTY flags only when interactive, so `-- cargo build` works from scripts/CI.
TTY_FLAGS=()
[[ -t 0 && -t 1 ]] && TTY_FLAGS+=(-it)

# Raise the open-file limit (large test runs), clamped to the host hard limit
# since rootless podman cannot exceed it.
FD_LIMIT=1048576
HOST_FD_HARD="$(ulimit -Hn 2>/dev/null || true)"
if [[ "${HOST_FD_HARD}" =~ ^[0-9]+$ && "${HOST_FD_HARD}" -lt "${FD_LIMIT}" ]]; then
    FD_LIMIT="${HOST_FD_HARD}"
fi

# --init reaps orphaned grandchildren; label=disable keeps SELinux from
# blocking the bind mounts; --userns=keep-id keeps file ownership matching.
exec podman run --rm \
    "${TTY_FLAGS[@]}" \
    --init \
    --pids-limit 8192 \
    --userns=keep-id \
    --ulimit "nofile=${FD_LIMIT}:${FD_LIMIT}" \
    --security-opt label=disable \
    --hostname "${CONTAINER_BASE}" \
    --name "${CONTAINER_BASE}-$$" \
    "${MOUNTS[@]}" \
    -w "${REPO_DIR}" \
    "${ENV_FLAGS[@]}" \
    "${IMAGE}" \
    "${CMD[@]}"
