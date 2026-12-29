#!/bin/sh
# licenses.sh: are all libraries that Gradle puts into the app on its page of licences (app/src/main/assets/licenses/list.txt), with their versions? Names what is missing. Run it after changing a dependency.
set -e; cd "$(dirname "$0")/.."; . tools/env.sh; L=app/src/main/assets/licenses/list.txt; N=0
D=$(./gradlew --console=plain -q :app:dependencies --configuration debugRuntimeClasspath | grep -oE '[a-z][a-zA-Z0-9._-]+:[a-zA-Z0-9._-]+:[^ ]+( -> [^ ]+)?' | sed -E 's/:[^:]* -> /:/' | sort -u)
for d in $D; do g=${d%%:*}; a=${d#*:}; v=${a#*:}; a=$(echo "${a%%:*}" | sed -E 's/-(android|jvm)$//'); grep -F "|$g: " "$L" | grep -E "[ ,]$a(,|\\||\$)" | cut -d'|' -f2 | grep -qwF -- "$v" || { echo "missing: $d"; N=1; }; done
for f in $(grep -E '^[^#=]' "$L" | cut -d'|' -f6 | sort -u); do [ -s "${L%/*}/$f" ] || { echo "no text: $f"; N=1; }; done; [ $N = 0 ] && echo "all $(echo "$D" | wc -l | tr -d ' ') libraries are listed"; exit $N
