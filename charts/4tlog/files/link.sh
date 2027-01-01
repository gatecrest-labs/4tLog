# Points files and folders an app writes beside its code at the data disk, then starts the app.
# Used for SQLite databases: SQLite follows the link and keeps its journal beside the real file,
# so processes sharing a database also share its journal.
# Usage: link.sh <data-folder> file:<path>|dir:<path> ... -- <command> [args...]
set -eu
data="$1"
shift
mkdir -p "$data/.links"
while [ "$1" != "--" ]; do
  kind="${1%%:*}"
  path="${1#*:}"
  target="$data/.links/$(printf '%s' "${path#/}" | tr / _)"
  [ "$kind" != "dir" ] || mkdir -p "$target"
  # Never link inside a real folder that happens to have this name.
  if [ -e "$path" ] && [ ! -L "$path" ]; then
    echo "link.sh: $path already exists and is not a link" >&2
    exit 1
  fi
  ln -sfn "$target" "$path"
  shift
done
shift
exec "$@"
