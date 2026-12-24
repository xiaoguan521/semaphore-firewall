"""Serve the same reviewed guides and offline tools from a checkout or the image."""
from io import BytesIO
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo


APP = Path(__file__).resolve().parent
ROOT = APP if (APP / ".agents").is_dir() else APP.parent
SKILL = ROOT / ".agents" / "skills" / "fw-troubleshoot"
GUIDES = ("connectivity", "policy-sync", "ansible", "emergency", "console",
          "docker", "kubernetes", "error-codes")
FILES = ("SKILL.md", "agents/openai.yaml", "scripts/diagnose.py",
         "scripts/diagnose-host.sh", "scripts/diagnose-console.sh", "scripts/diagnose-docker.sh",
         *(f"references/{key}.md" for key in GUIDES))


def read_asset(name):
    path = SKILL / name
    if path.resolve() != path or not path.is_file():
        raise FileNotFoundError(name)
    return path.read_bytes()


def guides():
    """The shared Markdown subset contains a title, sections and one step per line."""
    result = []
    for key in GUIDES:
        title = ""
        sections = []
        for line in read_asset(f"references/{key}.md").decode("utf-8").splitlines():
            if line.startswith("# ") and not title:
                title = line[2:]
            elif line.startswith("## "):
                sections.append({"title": line[3:], "steps": []})
            elif line.startswith("- ") and sections:
                sections[-1]["steps"].append(line[2:])
            elif line.strip():
                raise ValueError(f"Unsupported guide line in {key}")
        if not title or not sections or not all(s["steps"] for s in sections):
            raise ValueError(f"Incomplete guide {key}")
        result.append({"id": key, "title": title, "sections": sections})
    return result


def bundle():
    # Never traverse the checkout or package test fixtures, local files or secrets.
    buf = BytesIO()
    with ZipFile(buf, "w") as archive:
        for name in FILES:
            info = ZipInfo(f"fw-troubleshoot/{name}")
            info.create_system = 3
            info.external_attr = (0o100755 if name.endswith(".sh") else 0o100644) << 16
            archive.writestr(info, read_asset(name), compress_type=ZIP_DEFLATED)
    return buf.getvalue()


if __name__ == "__main__":
    target = ROOT / "dist" / "fw-troubleshoot.zip"
    target.parent.mkdir(exist_ok=True)
    target.write_bytes(bundle())
    print(target)
