"""Build one offline POSIX shell installer from static Linux executables."""
import base64
import gzip
from hashlib import sha256
from pathlib import Path

root = Path(__file__).resolve().parents[1]
dist = root / "dist"
platforms = {
    "x86_64|amd64": "x86_64",
    "aarch64|arm64": "aarch64",
    "armv7l|armv8l": "armv7",
    "i686": "i686",
}
installer = dist / "uni-install.sh"
parts = [
    (root / "packaging/installer.sh").read_text(),
    """
# Nothing is installed until the entire bundle has been received.
portable_uni_install() {
    prepare_uni_install "$@"
    command -v base64 >/dev/null || die "Install base64 (coreutils)."
    command -v gzip >/dev/null || die "Install gzip."
    case "$(uname -m)" in
""",
]
for pattern, arch in platforms.items():
    binary = (dist / f"linux-{arch}" / "uni").read_bytes()
    payload = base64.encodebytes(gzip.compress(binary, compresslevel=9, mtime=0)).decode()
    parts.append(f"""    {pattern})
        expected={sha256(binary).hexdigest()}
        base64 -d <<'UNI_BINARY' | gzip -dc > "$stage/uni"
{payload}UNI_BINARY
        ;;
""")
parts.append('    *) die "Unsupported CPU $(uname -m). Build from source using ./install.sh." ;;\n    esac\n')
for source, dest in [("uni.svg", "uni.svg"), ("LICENSE", "license")]:
    parts.append(f"""    cat > "$stage/{dest}" <<'UNI_FILE'
{(root / source).read_text().rstrip()}
UNI_FILE
""")
parts.append('    install_uni "$expected"\n}\nportable_uni_install "$@"\n')
installer.write_text("".join(parts))
installer.chmod(0o755)
(dist / "uni-install.sh.sha256").write_text(f"{sha256(installer.read_bytes()).hexdigest()}  {installer.name}\n")
assets = [installer] + [dist / f"linux-{arch}" / "uni" for arch in platforms.values()]
(dist / "SHA256SUMS").write_text("".join(
    f"{sha256(path.read_bytes()).hexdigest()}  {path.relative_to(dist)}\n" for path in assets
))
print(f"Created {installer.name} for {', '.join(platforms.values())}")
