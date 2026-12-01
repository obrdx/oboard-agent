#!/usr/bin/env bash
set -euo pipefail

# Fetches or builds the pinned upstream realm release binary and installs it as
# the bundled oboard-realm asset for one platform. The Agent no longer looks
# for a realm binary on the host PATH, so this pinned artifact is the only
# source of the port-forwarding backend.

AGENT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
MANIFEST="$AGENT_DIR/scripts/realm-manifest.json"
VENDORED_LICENSE="$AGENT_DIR/third_party/realm/LICENSE"
OUT_DIR=${1:?output directory is required}
OS_VALUE=${2:?target os is required}
ARCH_VALUE=${3:?target arch is required}

# Linux uses the static musl build. Windows amd64 uses the upstream MinGW
# build, which links only system DLLs; Windows arm64 builds the pinned upstream
# source with aarch64-pc-windows-gnullvm (UCRT + system DLLs only), avoiding
# the upstream MSVC build's VCRUNTIME140.dll dependency.
case "$OS_VALUE" in
  linux) TARGETS_KEY=targets ;;
  windows) TARGETS_KEY=windows_targets ;;
  *)
    echo "realm is bundled for linux and windows only, got $OS_VALUE" >&2
    exit 2
    ;;
esac

read -r REALM_VERSION REALM_MODE REALM_ARG1 REALM_ARG2 REALM_LICENSE_SHA256 < <(python3 - "$MANIFEST" "$TARGETS_KEY" "$ARCH_VALUE" <<'PY'
import json, sys
manifest = json.load(open(sys.argv[1]))
key, arch = sys.argv[2], sys.argv[3]
target = manifest.get(key, {}).get(arch)
if not target:
    sys.exit(f"realm-manifest.json does not pin a {key} asset for {arch}")
mode = target.get("mode", "archive")
if mode == "archive":
    print(manifest["version"], mode, target["asset"], target["sha256"], manifest["license_sha256"])
elif mode == "gnullvm-slim":
    print(manifest["version"], mode, target["rust_target"], target["features"], manifest["license_sha256"])
else:
    sys.exit(f"unsupported realm target mode: {mode}")
PY
)

sha256_of() {
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    sha256sum "$1" | awk '{print $1}'
  fi
}

actual_license=$(sha256_of "$VENDORED_LICENSE")
if [ "$actual_license" != "$REALM_LICENSE_SHA256" ]; then
  echo "Vendored realm LICENSE does not match realm-manifest.json license_sha256" >&2
  exit 1
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

mkdir -p "$OUT_DIR"
target="$OUT_DIR/oboard-realm-$OS_VALUE-$ARCH_VALUE"

if [ "$REALM_MODE" = "archive" ]; then
  REALM_ASSET=$REALM_ARG1
  REALM_SHA256=$REALM_ARG2

  url="https://github.com/zhboner/realm/releases/download/$REALM_VERSION/$REALM_ASSET"
  curl -fsSL --retry 3 --connect-timeout 20 "$url" -o "$tmp/$REALM_ASSET"
  actual=$(sha256_of "$tmp/$REALM_ASSET")
  if [ "$actual" != "$REALM_SHA256" ]; then
    echo "realm checksum mismatch for $REALM_ASSET: got $actual, expected $REALM_SHA256" >&2
    exit 1
  fi

  # Upstream ships a single stripped binary named realm at the archive root,
  # without an .exe suffix on Windows as well. Reject anything else rather than
  # installing an unexpected payload.
  contents=$(tar -tzf "$tmp/$REALM_ASSET")
  if [ "$contents" != "realm" ]; then
    echo "Unexpected layout in $REALM_ASSET:" >&2
    printf '%s\n' "$contents" >&2
    exit 1
  fi

  mkdir -p "$tmp/extract"
  tar -xzf "$tmp/$REALM_ASSET" -C "$tmp/extract"
  if [ ! -f "$tmp/extract/realm" ]; then
    echo "$REALM_ASSET does not contain a realm binary" >&2
    exit 1
  fi

  install -m 0755 "$tmp/extract/realm" "$target"
  echo "==> Bundled realm $REALM_VERSION for $OS_VALUE/$ARCH_VALUE at $target"
  exit 0
fi

RUST_TARGET=$REALM_ARG1
REALM_FEATURES=$REALM_ARG2

if ! command -v cargo >/dev/null 2>&1; then
  echo "cargo is required to build realm for $OS_VALUE/$ARCH_VALUE" >&2
  exit 1
fi

read -r SOURCE_URL SOURCE_SHA256 < <(python3 - "$MANIFEST" <<'PY'
import json, sys
source = json.load(open(sys.argv[1]))["source"]
print(source["url"], source["sha256"])
PY
)

source_archive="$tmp/realm-source.tar.gz"
curl -fsSL --retry 3 --connect-timeout 20 "$SOURCE_URL" -o "$source_archive"
actual_source=$(sha256_of "$source_archive")
if [ "$actual_source" != "$SOURCE_SHA256" ]; then
  echo "realm source checksum mismatch: got $actual_source, expected $SOURCE_SHA256" >&2
  exit 1
fi

mkdir -p "$tmp/src"
tar -xzf "$source_archive" -C "$tmp/src" --strip-components=1
if [ ! -f "$tmp/src/LICENSE" ] || [ "$(sha256_of "$tmp/src/LICENSE")" != "$REALM_LICENSE_SHA256" ]; then
  echo "Extracted realm source LICENSE does not match realm-manifest.json license_sha256" >&2
  exit 1
fi
# Upstream pins nightly in rust-toolchain.toml for its optional TLS transport
# crate; default-slim is pure Rust and compiles cleanly with stable rustc.
rm -f "$tmp/src/rust-toolchain.toml"

ensure_llvm_mingw() {
  if [ -n "${OBOARD_LLVM_MINGW_DIR:-}" ] && [ -x "$OBOARD_LLVM_MINGW_DIR/bin/aarch64-w64-mingw32-clang" ]; then
    export PATH="$OBOARD_LLVM_MINGW_DIR/bin:$PATH"
    return 0
  fi
  if command -v aarch64-w64-mingw32-clang >/dev/null 2>&1; then
    return 0
  fi
  local host_os host_arch host_key
  host_os=$(uname -s)
  host_arch=$(uname -m)
  case "$host_os/$host_arch" in
    Linux/x86_64|Linux/amd64) host_key=linux-amd64 ;;
    Linux/aarch64|Linux/arm64) host_key=linux-arm64 ;;
    Darwin/*) host_key=darwin-universal ;;
    *)
      echo "Unsupported host for automatic llvm-mingw download: $host_os/$host_arch (install aarch64-w64-mingw32-clang or set OBOARD_LLVM_MINGW_DIR)" >&2
      exit 1
      ;;
  esac
  read -r MINGW_PROVIDER MINGW_VERSION MINGW_ASSET MINGW_SHA256 < <(python3 - "$MANIFEST" "$host_key" <<'PY'
import json, sys
cfg = json.load(open(sys.argv[1]))["llvm_mingw"]
host = cfg["hosts"][sys.argv[2]]
print(cfg["provider"], cfg["version"], host["asset"], host["sha256"])
PY
  )
  local cache_root="${OBOARD_LLVM_MINGW_CACHE:-$tmp/llvm-mingw}"
  local install_dir="$cache_root/${MINGW_ASSET%.tar.xz}"
  if [ ! -x "$install_dir/bin/aarch64-w64-mingw32-clang" ]; then
    mkdir -p "$cache_root"
    local archive="$tmp/$MINGW_ASSET"
    local url="https://github.com/$MINGW_PROVIDER/releases/download/$MINGW_VERSION/$MINGW_ASSET"
    curl -fsSL --retry 3 --connect-timeout 20 "$url" -o "$archive"
    local actual_mingw
    actual_mingw=$(sha256_of "$archive")
    if [ "$actual_mingw" != "$MINGW_SHA256" ]; then
      echo "llvm-mingw checksum mismatch for $MINGW_ASSET: got $actual_mingw, expected $MINGW_SHA256" >&2
      exit 1
    fi
    local extract_tmp
    extract_tmp=$(mktemp -d "$cache_root/.extract.XXXXXX")
    tar -xf "$archive" -C "$extract_tmp"
    rm -rf "$install_dir"
    mv "$extract_tmp/${MINGW_ASSET%.tar.xz}" "$install_dir"
    rm -rf "$extract_tmp"
  fi
  export PATH="$install_dir/bin:$PATH"
}

ensure_llvm_mingw

(
  cd "$tmp/src"
  export CARGO_TARGET_DIR="$tmp/target"
  export CARGO_TARGET_AARCH64_PC_WINDOWS_GNULLVM_LINKER=aarch64-w64-mingw32-clang
  export CC_aarch64_pc_windows_gnullvm=aarch64-w64-mingw32-clang
  export AR_aarch64_pc_windows_gnullvm=aarch64-w64-mingw32-ar
  cargo build --release --locked --target "$RUST_TARGET" --no-default-features --features "$REALM_FEATURES"
)

built="$tmp/target/$RUST_TARGET/release/realm.exe"
if [ ! -f "$built" ]; then
  echo "Expected built realm binary at $built" >&2
  exit 1
fi

python3 - "$built" <<'PY'
import pathlib, struct, sys

data = pathlib.Path(sys.argv[1]).read_bytes()
if len(data) < 0x40 or data[:2] != b"MZ":
    sys.exit("built realm is not a valid PE executable")
pe_off = struct.unpack_from("<I", data, 0x3c)[0]
if data[pe_off:pe_off + 4] != b"PE\0\0":
    sys.exit("built realm has an invalid PE header")
machine, num_sections, _, _, _, opt_size, _ = struct.unpack_from("<HHIIIHH", data, pe_off + 4)
if machine != 0xAA64:
    sys.exit(f"expected ARM64 PE machine 0xaa64, got 0x{machine:04x}")
opt_off = pe_off + 24
if struct.unpack_from("<H", data, opt_off)[0] != 0x20B:
    sys.exit("expected PE32+ executable")
imp_rva, _ = struct.unpack_from("<II", data, opt_off + 120)
sec_off = opt_off + opt_size
sections = []
for i in range(num_sections):
    vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", data, sec_off + i * 40 + 8)
    sections.append((vaddr, vsize, rptr, rsize))

def rva_to_off(rva):
    for vaddr, vsize, rptr, rsize in sections:
        if vaddr <= rva < vaddr + max(vsize, rsize):
            return rptr + (rva - vaddr)
    return None

allowed_exact = {
    "kernel32.dll",
    "ntdll.dll",
    "advapi32.dll",
    "ws2_32.dll",
    "bcrypt.dll",
    "bcryptprimitives.dll",
    "iphlpapi.dll",
    "oleaut32.dll",
    "userenv.dll",
    "secur32.dll",
    "crypt32.dll",
}
allowed_prefixes = ("api-ms-win-core-", "api-ms-win-crt-")

dlls = []
if imp_rva:
    off = rva_to_off(imp_rva)
    if off is None:
        sys.exit("unable to resolve PE import table")
    while True:
        il, _, _, name_rva, ft = struct.unpack_from("<IIIII", data, off)
        if il == 0 and name_rva == 0 and ft == 0:
            break
        noff = rva_to_off(name_rva)
        if noff is None:
            sys.exit("unable to resolve imported DLL name")
        end = data.index(b"\0", noff)
        dlls.append(data[noff:end].decode("ascii", "replace"))
        off += 20

if not dlls:
    sys.exit("built realm PE import table is empty")

unexpected = []
for dll in dlls:
    lower = dll.lower()
    if lower in allowed_exact or lower.startswith(allowed_prefixes):
        continue
    unexpected.append(dll)

if unexpected:
    sys.exit(f"built realm imports non-system DLLs: {', '.join(sorted(set(unexpected)))}")
PY

install -m 0755 "$built" "$target"
echo "==> Built realm $REALM_VERSION ($REALM_FEATURES) for $OS_VALUE/$ARCH_VALUE at $target"
