#!/bin/sh
# Replays a recorded session in a new container: no network, this machine's tools (changes
# to them stay in the container), and an empty project folder that holds only what the log
# leaves out on purpose: the repository's .git and installed packages from the start.
#   replay.sh <work folder> <plugin root> <result.json> [extra replay options]
# SHIFT=<seconds>  the commands see a clock that is this far ahead
# CPUS=<list>      the processors to use, such as 0
# SECRETS=<file>   text that holds real values of removed secrets
# KEEP=<folder>    copy the replayed project there
# TRACE=<file>     write each attempt to open a connection there
set -eu
work=$1 plugin=$2 out=$3
shift 3
here=$(cd "$(dirname "$0")" && pwd)
machine=${CLAUDE_CONFIG_DIR:-$HOME/.claude}/omnilog
docker image inspect omnilog-empty >/dev/null 2>&1 || tar c --files-from /dev/null | docker import - omnilog-empty >/dev/null
tmp=$(mktemp -d "${TMPDIR:-/tmp}/omnilog-replay-XXXXXX")
tag=$(basename "$tmp")
# The project lies on the file system where it was recorded: ext4 lists a folder's files in
# an order that differs from one file system to the next, and find and grep print that order.
project=$(mktemp -d "$(dirname "$work")/.omnilog-replay-XXXXXX")
trap 'docker rm -f "$tag" >/dev/null 2>&1; docker volume ls -q --filter name="$tag" | xargs -r docker volume rm >/dev/null 2>&1; rm -rf "$tmp" "$project"' EXIT
trap 'exit 130' INT TERM

set -- "$work" "$@"
mkdir "$tmp/tmp"
mounts="-v $project:$work -v $tmp/tmp:/tmp"
n=0
for d in /usr /bin /sbin /lib /lib64 /etc /opt "$HOME/.cargo" "$HOME/.rustup" "$HOME/go" "$HOME/.local" "$HOME/.bun" "$HOME/.npm" "$HOME/.config/pip"; do
  [ -d "$d" ] || continue
  n=$((n + 1))
  mkdir -p "$tmp/up$n" "$tmp/work$n"
  docker volume create --driver local --opt type=overlay --opt device=overlay \
    --opt "o=lowerdir=$(readlink -f "$d"),upperdir=$tmp/up$n,workdir=$tmp/work$n" "$tag-$n" >/dev/null
  mounts="$mounts -v $tag-$n:$d"
  # An overlay does not show what is mounted inside the folder.
  for m in $(cut -d' ' -f2 /proc/mounts | grep "^$d/" | grep -v '\\' | sort -u); do
    mounts="$mounts -v $m:$m:ro"
  done
done
for f in "$HOME/.gitconfig" "$HOME/.npmrc"; do
  [ -f "$f" ] && mounts="$mounts -v $f:$f:ro"
done
[ -d "$work.unwatched-at-start" ] && mounts="$mounts -v $work.unwatched-at-start:/unwatched-at-start:ro"
[ -n "${CPUS:-}" ] && mounts="$mounts --cpuset-cpus $CPUS"
[ -n "${KEEP:-}" ] && mkdir -p "$KEEP" && mounts="$mounts -v $(cd "$KEEP" && pwd):/keep"
if [ -n "${SECRETS:-}" ]; then
  mounts="$mounts -v $SECRETS:/secrets:ro"
  set -- "$@" --secrets /secrets
fi
wrap=
if [ -n "${SHIFT:-}" ]; then
  gcc -shared -fPIC -O1 -o "$tmp/shift.so" "$here/shift.c" -ldl
  mounts="$mounts -v $tmp/shift.so:/shift.so:ro"
  wrap="env LD_PRELOAD=/shift.so CLOCK_SHIFT=$SHIFT"
fi
if [ -n "${TRACE:-}" ]; then
  mkdir "$tmp/trace"
  mounts="$mounts -v $tmp/trace:/trace"
  # strace itself, and with it the times it notes, stays on the real clock.
  wrap="strace -f -qq -ttt --seccomp-bpf -e trace=connect,sendto,sendmsg,sendmmsg -e signal=none -o /trace/net $wrap"
fi
OMNILOG_REPLAY_MASK=$(python3 -c 'import hashlib,sys;print(hashlib.sha256(b"omnilog mask "+bytes.fromhex(open(sys.argv[1]).read().strip())).hexdigest())' "$machine/key")
export OMNILOG_REPLAY_MASK
# shellcheck disable=SC2086
docker run --rm --name "$tag" --network none --hostname "$(hostname)" $mounts \
  -e "HOME=$HOME" -e "PATH=$PATH" -e OMNILOG_REPLAY_MASK \
  -v "$work.git-at-start:/git-at-start:ro" -v "$work/.claude/.omnilog:/log/.omnilog:ro" -v "$plugin/bin:/omnilog:ro" \
  omnilog-empty /bin/sh -c 'wrap=$1 w=$2; shift 2; mkdir -p "$w" /tmp /var/tmp "$HOME/.cache" && chmod 1777 /tmp /var/tmp && cp -r /git-at-start "$w/.git"
    if [ -d /unwatched-at-start ]; then cp -a /unwatched-at-start/. "$w/"; fi
    # The shell stays, as process 1, to collect the ended processes that nobody waits for.
    $wrap /omnilog/omnilog replay --here --over --json --into "$w" "$@" /log/.omnilog/log.jsonl; code=$?
    if [ -d /keep ]; then cp -a "$w" /keep/; fi
    exit $code' \
  sh "$wrap" "$@" >"$out" 2>"$out.steps" </dev/null || true
if [ -n "${TRACE:-}" ]; then cp "$tmp/trace/net" "$TRACE" 2>/dev/null || : >"$TRACE"; fi
python3 - "$out" <<'P'
import json,sys
try: r=json.load(open(sys.argv[1]))
except Exception: print("NO RESULT", open(sys.argv[1]+".steps").read()[-600:]); sys.exit()
print("MATCH" if r["match"] else "DIFFER", "ran",r["ran"],"wrote",r["written"],"applied",r["applied"],"changed",r["changed"],"of",r["files"],"uses",r["uses"],[(d["path"],d["why"]) for d in r["differ"][:6]])
P
