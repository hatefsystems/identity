#!/usr/bin/env bash
# Optional native accessibility tooling for Debian 13 review workspaces.
set -euo pipefail

if [[ $# -ne 1 ]]; then
  printf 'Usage: %s <workspace-local install directory>\n' "$0" >&2
  exit 2
fi

source /etc/os-release
if [[ "$ID" != debian || "$VERSION_CODENAME" != trixie ]]; then
  printf 'This installer requires Debian 13 (trixie).\n' >&2
  exit 2
fi

destination=$(realpath -m -- "$1")
if [[ -s "$destination/activate" ]]; then
  printf 'Native accessibility tooling is installed at %s.\n' "$destination"
  exit 0
fi

if [[ -e "$destination" ]]; then
  printf 'Choose a new installation directory. %s already exists.\n' "$destination" >&2
  exit 2
fi

multiarch=$(dpkg-architecture -qDEB_HOST_MULTIARCH)
mkdir -p -- "$(dirname -- "$destination")"
build=$(mktemp -d "${destination}.install.XXXXXX")
trap 'rm -rf -- "$build"' EXIT
mkdir -p "$build"/{apt-options,lists/partial,archives/partial,debs,stage/root}
printf '%s\n' 'deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] https://deb.debian.org/debian trixie main' > "$build/sources.list"
cat > "$build/apt.conf" <<CONFIG
Dir::Etc::Main "$build/no-main";
Dir::Etc::Parts "$build/apt-options";
Dir::Etc::SourceList "$build/sources.list";
Dir::Etc::SourceParts "$build/no-sources";
Dir::State::Lists "$build/lists";
Dir::Cache::Archives "$build/archives";
Dir::Cache::pkgcache "";
Dir::Cache::srcpkgcache "";
Acquire::Languages "none";
CONFIG
export APT_CONFIG="$build/apt.conf"
apt-get update
apt-get -s --no-install-recommends install orca speech-dispatcher-espeak-ng espeak-ng > "$build/install-plan"
if grep -qE '^Inst [^ ]+ \[|^Remv ' "$build/install-plan"; then
  printf 'The native tooling would require host package upgrades or removals.\n' >&2
  exit 1
fi
mapfile -t packages < <(awk '/^Inst / {sub(/^\(/, "", $3); print $2 "=" $3}' "$build/install-plan")
if (("${#packages[@]}" == 0)); then
  printf 'Native dependencies are installed through the host package manager.\n'
  exit 0
fi
(
  cd "$build/debs"
  apt-get download "${packages[@]}"
  for archive in ./*.deb; do
    dpkg-deb -x "$archive" "$build/stage/root"
  done
)

# Host-installed dependencies remain in their normal search paths.
lib="$destination/root/usr/lib/$multiarch"
printf 'export PATH=%q:$PATH\n' "$destination/root/usr/bin" > "$build/stage/activate"
printf 'export LD_LIBRARY_PATH=%q${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}\n' "$lib" >> "$build/stage/activate"
printf 'export GI_TYPELIB_PATH=%q${GI_TYPELIB_PATH:+:$GI_TYPELIB_PATH}\n' "$lib/girepository-1.0" >> "$build/stage/activate"
printf 'export PYTHONPATH=%q${PYTHONPATH:+:$PYTHONPATH}\n' "$destination/root/usr/lib/python3/dist-packages" >> "$build/stage/activate"
printf 'export ESPEAK_DATA_PATH=%q\n' "$lib" >> "$build/stage/activate"
mv -T -- "$build/stage" "$destination"
printf 'Source %s/activate in your native review session.\n' "$destination"
