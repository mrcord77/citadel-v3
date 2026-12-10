#!/usr/bin/env bash
set -euo pipefail
if (( $# != 2 )); then
  echo 'Usage: JAVA_HOME=/supported/JDK21 ./build.sh DEPENDENCY_DIRECTORY OUTPUT_DIRECTORY' >&2
  exit 2
fi
: "${JAVA_HOME:?use a supported JDK21 or newer}"
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1" "$2"
dependencies=$(realpath "$1")
output=$(realpath "$2")
fetch() {
  local name=$1 path=$2
  if [[ ! -f "$dependencies/$name" ]]; then
    curl --proto '=https' --tlsv1.2 --fail --location \
      "https://repo.maven.apache.org/maven2/$path/$name" -o "$dependencies/$name.part"
    mv -- "$dependencies/$name.part" "$dependencies/$name"
  fi
}
fetch gson-2.15.0.jar com/google/code/gson/gson/2.15.0
fetch error_prone_annotations-2.50.0.jar com/google/errorprone/error_prone_annotations/2.50.0
(cd "$dependencies"; sha256sum -c "$here/DEPENDENCIES.sha256")
"$JAVA_HOME/bin/javac" -Xlint:all -Werror \
  -cp "$dependencies/gson-2.15.0.jar:$dependencies/error_prone_annotations-2.50.0.jar" \
  -d "$output" "$here/src/main/java/org/citadel/examples/"*.java
