#!/usr/bin/env python3
"""Sign a completed Release build on a Mac, or verify its public signatures in Actions."""
import argparse
import base64
import getpass
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import struct
import subprocess
import tarfile
import tempfile
import zipfile
import zlib

REPO = "Thunder-077/UnEasyConnect"
SERIAL = "055321BFB4B04FDBBB342F8AB5BFF218"
THUMBPRINT = "F38AAE47D6BC043B8B17E4271415896F8DD5D643"
SSIGN = {
    "arm64": ("aarch64", "d6ee93e68e7a6f4e207d4019e887c11d8b333ce39c130bd59d93667ffcf464b3"),
    "x86_64": ("x86_64", "1e6f006a17995675d5a7aab5eaeb10cafa829f833c8bcdfd1ed15597149f1303"),
}


def gh(*args, data=None):
    return subprocess.check_output(["gh", *args], input=data, encoding="utf-8").strip()


def fetch(run_id, root):
    run = json.loads(gh("api", f"repos/{REPO}/actions/runs/{run_id}"))
    tag = run["head_branch"]
    if (run["path"] != ".github/workflows/release.yml" or run["event"] not in ("push", "workflow_dispatch")
            or run["conclusion"] != "success" or not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-[\w.-]+)?", tag)):
        raise ValueError("Expected a successful Release tag build")
    if gh("api", f"repos/{REPO}/commits/refs/tags/{tag}", "--jq", ".sha") != run["head_sha"]:
        raise ValueError("Tag moved since build")
    print(f"{REPO} {tag} @ {run['head_sha']}", flush=True)
    files = {}
    for arch in ("amd64", "arm64"):
        folder = root / arch
        gh("run", "download", str(run_id), "-R", REPO, "-n", f"packages-windows_{arch}", "-D", str(folder))
        checks = (folder / "SHA256SUMS").read_text().splitlines()
        for suffix, exe in (("-cli", "uneasyconnect.exe"), ("-desktop", "UnEasyConnect.exe")):
            name = f"uneasyconnect{suffix}_{tag}_windows_{arch}.zip"
            archive = folder / name
            if f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {name}" not in checks:
                raise ValueError(f"Checksum mismatch: {name}")
            with zipfile.ZipFile(archive) as z:
                if z.namelist() != [exe]:
                    raise ValueError(f"Unexpected contents: {name}")
                # Separate folders because the executable names differ only in case.
                path = folder / archive.stem / exe
                path.parent.mkdir()
                path.write_bytes(z.read(exe))
                files[name] = path
    return tag, files


def offsets(pe):
    header = struct.unpack_from("<I", pe, 60)[0]
    opt = header + 24
    if pe[header:header+4] != b"PE\0\0" or pe[opt:opt+2] != b"\x0b\x02":
        raise ValueError("Expected PE32+")
    checksum, directory = opt + 64, opt + 112 + 4 * 8
    if pe[directory:directory+8] != bytes(8):
        raise ValueError("Expected an unsigned executable")
    return checksum, directory


def attach(original, blob):
    # Rebuild from the CI executable. Only the checksum and WIN_CERTIFICATE are supplied.
    checksum, directory = offsets(original)
    table = blob[4:]
    if len(table) < 8 or len(table) % 8 or struct.unpack_from("<HH", table, 4) != (512, 2):
        raise ValueError("Invalid Authenticode certificate table")
    pe = bytearray(original + bytes(-len(original) % 8))
    pe[checksum:checksum+4] = blob[:4]
    struct.pack_into("<II", pe, directory, len(pe), len(table))
    return bytes(pe) + table


def detach(original, signed):
    checksum, directory = offsets(original)
    start, size = struct.unpack_from("<II", signed, directory)
    blob = signed[checksum:checksum+4] + signed[start:start+size]
    if attach(original, blob) != signed:
        raise ValueError("Signed file differs from the build outside the signature fields")
    return blob


def sign_files(files, root):
    arch, digest = SSIGN[platform.machine()]
    archive = root / f"ssign-macos-{arch}.tar.gz"
    gh("release", "download", "v0.1.13", "-R", "le-syl21/ssign", "-p", archive.name, "-D", str(root))
    if hashlib.sha256(archive.read_bytes()).hexdigest() != digest:
        raise ValueError("ssign checksum mismatch")
    tool = root / "ssign"
    with tarfile.open(archive) as tar:
        tool.write_bytes(tar.extractfile("ssign").read())
    tool.chmod(0o700)
    originals = {name: path.read_bytes() for name, path in files.items()}
    for pe in originals.values():
        offsets(pe)
    if not os.isatty(0):
        raise ValueError("Run interactively in Terminal")
    email = input("SimplySign 邮箱（签署上述版本的四个 EXE 并发布到 GitHub）: ").strip()
    token = getpass.getpass("SimplySign 手机动态码: ").strip()
    if not email or not re.fullmatch("[0-9]{6}", token):
        raise ValueError("Expected email and six-digit code")
    subprocess.run([tool, "--cert-serial", SERIAL, *files.values()], check=True,
                   env={"PATH": os.environ["PATH"], "HOME": str(root), "XDG_RUNTIME_DIR": str(root),
                        "CERTUM_EMAIL": email, "CERTUM_TOKEN": token})
    return {name: base64.b64encode(detach(originals[name], path.read_bytes())).decode()
            for name, path in files.items()}


def sign(files, root):
    signatures = sign_files(files, root)
    public = base64.b64encode(zlib.compress(json.dumps(signatures).encode())).decode()
    if len(public) > 64000:
        raise ValueError("Signature payload exceeds workflow dispatch limit")
    return public


def dispatch(run_id, public):
    print(gh("workflow", "run", "publish.yml", "-R", REPO, "--ref", "main", "--json",
             data=json.dumps({"build_run": str(run_id), "signatures": public})))


def verify(path):
    subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-Command", """
        $ErrorActionPreference = 'Stop'
        $s = Get-AuthenticodeSignature -LiteralPath $env:SIGNED_EXE
        if ($s.Status -ne 'Valid' -or $s.SignerCertificate.Thumbprint -ne $env:EXPECTED_SIGNER -or
            !$s.TimeStamperCertificate -or $s.SignatureType -ne 'Authenticode') {
            throw "Invalid signer, timestamp or signature: $($s.StatusMessage)"
        }
    """], check=True, env=dict(os.environ, SIGNED_EXE=str(path), EXPECTED_SIGNER=THUMBPRINT))


def publish(files, payload):
    raw = zlib.decompressobj().decompress(base64.b64decode(payload, validate=True), 262144)
    signatures = json.loads(raw)
    if signatures.keys() != files.keys():
        raise ValueError("Expected exactly four Windows signatures")
    out = Path("dist")
    out.mkdir()
    checks = []
    for name, path in files.items():
        path.write_bytes(attach(path.read_bytes(), base64.b64decode(signatures[name], validate=True)))
        verify(path)
        archive = out / name
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
            z.write(path, path.name)
        checks.append(f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {name}\n")
    (out / "SHA256SUMS").write_bytes("".join(checks).encode())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_id", type=int)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--verify", action="store_true", help="Actions only")
    mode.add_argument("--retry", action="store_true", help="resend saved public signatures without signing again")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        tag, files = fetch(args.run_id, Path(temp))
        saved = Path(__file__).resolve().parents[1] / "dist" / f"signatures-{args.run_id}.txt"
        if args.verify:
            event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
            publish(files, event["inputs"]["signatures"])
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
                print(f"version={tag}", file=output)
        elif args.retry:
            dispatch(args.run_id, saved.read_text(encoding="ascii"))
        else:
            public = sign(files, Path(temp))
            saved.parent.mkdir(exist_ok=True)
            saved.write_text(public, encoding="ascii")
            dispatch(args.run_id, public)
