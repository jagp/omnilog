#!/bin/sh
# Replays a recorded session in a new container: no network, this machine's tools mounted
# read-only, an empty project folder that holds only the repository's .git from the start.
#   replay.sh <work folder> <plugin root> <result.json> [extra replay options]
set -eu
work=$1 plugin=$2 out=$3
shift 3
machine=${CLAUDE_CONFIG_DIR:-$HOME/.claude}/omnilog
docker image inspect omnilog-empty >/dev/null 2>&1 || tar c --files-from /dev/null | docker import - omnilog-empty >/dev/null
mounts=
for d in /usr /bin /lib /lib64 /sbin /etc /opt /root/.cargo /root/.rustup; do
  [ -e "$d" ] && mounts="$mounts -v $d:$d:ro"
done
mask=$(python3 -c 'import hashlib,sys;print(hashlib.sha256(b"omnilog mask "+bytes.fromhex(open(sys.argv[1]).read().strip())).hexdigest())' "$machine/key")
# shellcheck disable=SC2086
docker run --rm --network none $mounts --tmpfs /tmp:exec --tmpfs /root/.cache \
  -e HOME=/root -e "PATH=$PATH" -e "OMNILOG_REPLAY_MASK=$mask" -e PYTHONDONTWRITEBYTECODE= \
  -v "$work.git-at-start:/git-at-start:ro" -v "$work/.claude/.omnilog:/log/.omnilog:ro" -v "$plugin/bin:/omnilog:ro" \
  omnilog-empty /bin/sh -c 'mkdir -p "$1" && cp -r /git-at-start "$1/.git" && w=$1 && shift && exec /omnilog/omnilog replay --here --over --json --into "$w" "$@" /log/.omnilog/log.jsonl' \
  sh "$work" "$@" >"$out" 2>"$out.steps" || true
python3 - "$out" <<'P'
import json,sys
try: r=json.load(open(sys.argv[1]))
except Exception: print("NO RESULT", open(sys.argv[1]+".steps").read()[-600:]); sys.exit()
print("MATCH" if r["match"] else "DIFFER", "ran",r["ran"],"wrote",r["written"],"applied",r["applied"],"changed",r["changed"],"of",r["files"],"uses",r["uses"],[(d["path"],d["why"]) for d in r["differ"][:6]])
P
