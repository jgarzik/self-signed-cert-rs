#!/usr/bin/env python3
"""Build Linux release archives (.tar.gz), Debian (.deb), and RPM (.rpm)
packages for self-signed-cert.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

PACKAGE_NAME = "self-signed-cert"
SUMMARY = "Generate self-signed root CA and TLS server certificates"
DESCRIPTION = (
    "self-signed-cert is a CLI tool that generates a local name-constrained "
    "root CA and TLS server certificate/key pair (PEM or zip) for testing, "
    "supporting ECDSA (P-384/P-521/P-256), Ed25519, RSA, and ML-DSA."
)
HOMEPAGE = "https://github.com/jgarzik/self-signed-cert-rs"
MAINTAINER = "Jeff Garzik <https://github.com/jgarzik/self-signed-cert-rs>"
LICENSE_SPDX = "MIT"

SEMVER_RE = re.compile(r"^v?(\d+\.\d+\.\d+)(?:-([0-9A-Za-z.-]+))?$")


def parse_version(raw: str) -> tuple[str, str, str, str, str]:
    """Return (clean, deb_ver, deb_file_ver, rpm_ver, rpm_rel) from SemVer.

    Debian control `Version` uses '~' before prerelease identifiers so dpkg
    sorts prereleases below the final release.  The `.deb` output filename
    omits '~' because GitHub Releases rewrites '~' to '.' in uploaded asset
    names, which would break `SHA256SUMS` verification.
    """
    match = SEMVER_RE.match(raw.strip())
    if not match:
        raise ValueError(
            f"invalid version {raw!r}: expected SemVer like '2.1.0' "
            "or 'v2.1.0-rc.1'"
        )
    base, pre = match.group(1), match.group(2)
    if pre:
        clean = f"{base}-{pre}"
        deb_ver = f"{base}~{pre.replace('-', '.')}-1"
        deb_file_ver = f"{clean}-1"
        rpm_ver = base
        rpm_rel = f"0.1.{re.sub(r'[^0-9A-Za-z.]', '.', pre)}"
    else:
        clean = base
        deb_ver = f"{base}-1"
        deb_file_ver = deb_ver
        rpm_ver = base
        rpm_rel = "1"
    return clean, deb_ver, deb_file_ver, rpm_ver, rpm_rel


def is_dynamically_linked(binary: Path) -> bool:
    """Return True if the ELF binary declares a dynamic loader (PT_INTERP)."""
    out = subprocess.run(
        ["readelf", "-l", str(binary)],
        check=True,
        capture_output=True,
        text=True,
    )
    return "INTERP" in out.stdout


def detect_deb_depends(binary: Path) -> str | None:
    """Compute Debian `Depends` from actual binary linkage.

    Static binaries (e.g. musl) have no shared library dependencies; dynamic
    binaries derive exact library/symbol floors via `dpkg-shlibdeps` so the
    package never under-declares its glibc requirement.
    """
    if not is_dynamically_linked(binary):
        return None

    with tempfile.TemporaryDirectory(prefix="ssc-shlibs-") as tmp:
        tmp_path = Path(tmp)
        (tmp_path / "debian").mkdir()
        (tmp_path / "debian" / "control").write_text(
            f"Source: {PACKAGE_NAME}\n\n"
            f"Package: {PACKAGE_NAME}\n"
            "Architecture: amd64\n",
            encoding="utf-8",
        )
        out = subprocess.run(
            ["dpkg-shlibdeps", "-O", str(binary)],
            cwd=tmp_path,
            check=True,
            capture_output=True,
            text=True,
        )
        for line in out.stdout.splitlines():
            if line.startswith("shlibs:Depends="):
                deps = line.split("=", 1)[1].strip()
                return deps or None
    return None


def build_tarball(
    binary: Path,
    readme: Path,
    license_file: Path,
    out_dir: Path,
    clean_ver: str,
) -> Path:
    stem = f"{PACKAGE_NAME}-{clean_ver}-linux-x86_64"
    out_path = out_dir / f"{stem}.tar.gz"
    with tarfile.open(out_path, "w:gz") as tf:
        for src, rel, mode in [
            (binary, f"{stem}/{PACKAGE_NAME}", 0o755),
            (readme, f"{stem}/README.md", 0o644),
            (license_file, f"{stem}/LICENSE", 0o644),
        ]:
            info = tf.gettarinfo(src, arcname=rel)
            info.uid = 0
            info.gid = 0
            info.uname = "root"
            info.gname = "root"
            info.mode = mode
            with src.open("rb") as fh:
                tf.addfile(info, fh)
    return out_path


def build_deb(
    binary: Path,
    readme: Path,
    license_file: Path,
    out_dir: Path,
    deb_ver: str,
    deb_file_ver: str,
) -> Path:
    out_path = out_dir / f"{PACKAGE_NAME}_{deb_file_ver}_amd64.deb"
    depends = detect_deb_depends(binary)
    with tempfile.TemporaryDirectory(prefix="ssc-deb-") as tmp:
        root = Path(tmp) / "pkg"
        bin_dir = root / "usr/bin"
        doc_dir = root / f"usr/share/doc/{PACKAGE_NAME}"
        debian_dir = root / "DEBIAN"
        bin_dir.mkdir(parents=True)
        doc_dir.mkdir(parents=True)
        debian_dir.mkdir(parents=True)

        dst_bin = bin_dir / PACKAGE_NAME
        shutil.copy2(binary, dst_bin)
        os.chmod(dst_bin, 0o755)
        shutil.copy2(readme, doc_dir / "README.md")
        os.chmod(doc_dir / "README.md", 0o644)
        shutil.copy2(license_file, doc_dir / "copyright")
        os.chmod(doc_dir / "copyright", 0o644)

        installed_kib = max(
            1,
            (
                dst_bin.stat().st_size
                + (doc_dir / "README.md").stat().st_size
                + (doc_dir / "copyright").stat().st_size
            )
            // 1024,
        )
        control_lines = [
            f"Package: {PACKAGE_NAME}",
            f"Version: {deb_ver}",
            "Section: utils",
            "Priority: optional",
            "Architecture: amd64",
            f"Installed-Size: {installed_kib}",
        ]
        if depends:
            control_lines.append(f"Depends: {depends}")
        control_lines.extend(
            [
                f"Maintainer: {MAINTAINER}",
                f"Homepage: {HOMEPAGE}",
                f"Description: {SUMMARY}",
                f" {DESCRIPTION}",
            ]
        )
        control = "\n".join(control_lines) + "\n"
        (debian_dir / "control").write_text(control, encoding="utf-8")
        os.chmod(debian_dir / "control", 0o644)

        subprocess.run(
            [
                "dpkg-deb",
                "--root-owner-group",
                "--build",
                str(root),
                str(out_path),
            ],
            check=True,
        )
    return out_path


def build_rpm(
    binary: Path,
    readme: Path,
    license_file: Path,
    out_dir: Path,
    rpm_ver: str,
    rpm_rel: str,
) -> Path:
    with tempfile.TemporaryDirectory(prefix="ssc-rpm-") as tmp:
        topdir = Path(tmp) / "rpmbuild"
        for sub in ("BUILD", "BUILDROOT", "RPMS", "SOURCES", "SPECS", "SRPMS"):
            (topdir / sub).mkdir(parents=True)

        sources = topdir / "SOURCES"
        shutil.copy2(binary, sources / PACKAGE_NAME)
        os.chmod(sources / PACKAGE_NAME, 0o755)
        shutil.copy2(readme, sources / "README.md")
        shutil.copy2(license_file, sources / "LICENSE")

        spec = f"""%define debug_package %{{nil}}
%global _build_id_links none
%global __brp_strip %{{nil}}
%global __brp_strip_comment_note %{{nil}}
%global __brp_strip_static_archive %{{nil}}

Name:           {PACKAGE_NAME}
Version:        {rpm_ver}
Release:        {rpm_rel}
Summary:        {SUMMARY}
License:        {LICENSE_SPDX}
URL:            {HOMEPAGE}
ExclusiveArch:  x86_64
AutoReqProv:    yes

%description
{DESCRIPTION}

%install
install -D -m 0755 %{{_sourcedir}}/{PACKAGE_NAME} \\
    %{{buildroot}}%{{_bindir}}/{PACKAGE_NAME}
install -D -m 0644 %{{_sourcedir}}/README.md \\
    %{{buildroot}}%{{_datadir}}/doc/{PACKAGE_NAME}/README.md
install -D -m 0644 %{{_sourcedir}}/LICENSE \\
    %{{buildroot}}%{{_datadir}}/licenses/{PACKAGE_NAME}/LICENSE

%files
%{{_bindir}}/{PACKAGE_NAME}
%doc %{{_datadir}}/doc/{PACKAGE_NAME}/README.md
%license %{{_datadir}}/licenses/{PACKAGE_NAME}/LICENSE
"""
        spec_path = topdir / "SPECS" / f"{PACKAGE_NAME}.spec"
        spec_path.write_text(spec, encoding="utf-8")

        subprocess.run(
            [
                "rpmbuild",
                "--define",
                f"_topdir {topdir}",
                "--target",
                "x86_64",
                "-bb",
                str(spec_path),
            ],
            check=True,
        )

        rpms = sorted((topdir / "RPMS").rglob("*.rpm"))
        if len(rpms) != 1:
            raise RuntimeError(f"expected 1 built RPM, found {rpms}")
        out_path = out_dir / rpms[0].name
        shutil.copy2(rpms[0], out_path)
    return out_path


def write_sha256sums(artifacts: list[Path], out_dir: Path) -> Path:
    lines: list[str] = []
    for path in sorted(artifacts, key=lambda p: p.name):
        digest = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                digest.update(chunk)
        lines.append(f"{digest.hexdigest()}  {path.name}\n")
    sums_path = out_dir / "SHA256SUMS"
    sums_path.write_text("".join(lines), encoding="utf-8")
    return sums_path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--version", required=True, help="Release SemVer (e.g. v2.1.0)"
    )
    parser.add_argument(
        "--binary",
        type=Path,
        required=True,
        help="Path to compiled self-signed-cert binary",
    )
    parser.add_argument(
        "--out-dir", type=Path, required=True, help="Output directory"
    )
    parser.add_argument(
        "--readme",
        type=Path,
        default=Path("README.md"),
        help="Path to README.md",
    )
    parser.add_argument(
        "--license",
        type=Path,
        default=Path("LICENSE"),
        help="Path to LICENSE",
    )
    parser.add_argument(
        "--formats",
        default="tar,deb,rpm",
        help="Comma-separated formats to build (subset of tar,deb,rpm)",
    )
    parser.add_argument(
        "--no-checksums",
        action="store_true",
        help="Skip writing SHA256SUMS (useful when merging with other platforms)",
    )
    args = parser.parse_args()

    binary = args.binary.resolve()
    readme = args.readme.resolve()
    license_file = args.license.resolve()
    for path in (binary, readme, license_file):
        if not path.is_file():
            raise SystemExit(f"missing required input file: {path}")
    if not (binary.stat().st_mode & stat.S_IXUSR):
        raise SystemExit(f"binary is not executable: {binary}")

    clean_ver, deb_ver, deb_file_ver, rpm_ver, rpm_rel = parse_version(
        args.version
    )
    args.out_dir.mkdir(parents=True, exist_ok=True)
    out_dir = args.out_dir.resolve()

    formats = [f.strip() for f in args.formats.split(",") if f.strip()]
    unknown = sorted(set(formats) - {"tar", "deb", "rpm"})
    if unknown:
        raise SystemExit(f"unknown format(s): {', '.join(unknown)}")

    built: list[Path] = []
    if "tar" in formats:
        built.append(
            build_tarball(binary, readme, license_file, out_dir, clean_ver)
        )
    if "deb" in formats:
        built.append(
            build_deb(
                binary, readme, license_file, out_dir, deb_ver, deb_file_ver
            )
        )
    if "rpm" in formats:
        built.append(
            build_rpm(binary, readme, license_file, out_dir, rpm_ver, rpm_rel)
        )
    if not args.no_checksums:
        built.append(write_sha256sums(built, out_dir))

    for path in built:
        print(f"built: {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
