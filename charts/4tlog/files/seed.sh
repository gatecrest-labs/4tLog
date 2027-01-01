# Copies starting files onto the data disk. A file that already exists is never touched.
# Usage: seed.sh <seed-folder> <target-folder>
set -eu
mkdir -p "$2"
for source in "$1"/*; do
  name="${source##*/}"
  if [ ! -e "$2/$name" ]; then
    # Copy then rename, so an interrupted start cannot leave half a file behind.
    cp "$source" "$2/$name.partial"
    mv "$2/$name.partial" "$2/$name"
  fi
done
