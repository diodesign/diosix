#!/usr/bin/env python3
"""Render static Diosix edition pages from templates/edition.html."""

import argparse
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent
TEMPLATE_PATH = ROOT / "templates" / "edition.html"
VERSION = "26.1"

PERSONAL_DMA_NOTE = (
    '<p class="dma-callout">On hardware without an input-output memory '
    "management unit (IOMMU), delegated controllers perform direct memory "
    "access (DMA) outside page translations and require explicit DMA trust. "
    '<a href="https://github.com/diodesign/diosix/blob/stable/docs/'
    'security.md#direct-device-passthrough-and-dma-security">'
    "Read DMA security ↗</a></p>"
)

EDITIONS = {
    "core": {
        "LABEL": "Core",
        "LEAD": (
            "A minimal headless hypervisor for appliances, embedded boards, "
            "and single-host sandboxes."
        ),
        "SPEC_CONTENTS": (
            "Machine-mode (M-mode) hypervisor, 640 MiB GPT live image, "
            "QEMU launcher"
        ),
        "QEMU_VERIFY_PROSE": (
            "Inside the root virtual machine (VM), run "
            "<code>dsx host info</code>."
        ),
        "INSTALL_CMD": (
            "dsx host install --disk /dev/nvme0n1 --edition core "
            "--hostname core-01"
        ),
        "BUILD_CMD": "./scripts/build.sh -Dedition=core run",
        "DMA_NOTE_BLOCK": "",
    },
    "personal": {
        "LABEL": "Personal",
        "LEAD": (
            "A small SSH management virtual machine (VM) paired with a "
            "swappable direct-hardware desktop VM."
        ),
        "SPEC_CONTENTS": (
            "Machine-mode (M-mode) hypervisor, 640 MiB GPT live image, "
            "QEMU launcher"
        ),
        "QEMU_VERIFY_PROSE": (
            "Inside the root VM, run <code>dsx personal status</code>."
        ),
        "INSTALL_CMD": (
            "dsx host install --disk /dev/nvme0n1 --edition personal "
            "--personal-image /var/lib/diosix/images/desktop.img "
            "--dma-trusted --auto-start"
        ),
        "BUILD_CMD": "./scripts/build.sh -Dedition=personal run-personal",
        "DMA_NOTE_BLOCK": PERSONAL_DMA_NOTE,
    },
    "swarm": {
        "LABEL": "Swarm",
        "LEAD": (
            "Self-orchestrating virtual machine (VM) and multi-host fleets "
            "guarded by machine-mode (M-mode) consensus."
        ),
        "SPEC_CONTENTS": (
            "M-mode hypervisor, 640 MiB GPT live image, QEMU launcher"
        ),
        "QEMU_VERIFY_PROSE": (
            "Inside the root VM, run <code>dsx swarm status</code>."
        ),
        "INSTALL_CMD": (
            "dsx host install --disk /dev/nvme0n1 --edition swarm "
            "--stewards --standby-root"
        ),
        "BUILD_CMD": "./scripts/build.sh -Dedition=swarm run-swarm",
        "DMA_NOTE_BLOCK": "",
    },
}


def render_edition(template: str, slug: str, meta: dict[str, str]) -> str:
    """Substitute edition placeholders and check for leftover tokens."""
    dir_name = f"diosix-{VERSION}-{slug}-riscv64"
    values = {
        **meta,
        "SLUG": slug,
        "DIR_NAME": dir_name,
        "TAR_NAME": f"{dir_name}.tar.xz",
        "CORE_CURRENT": ' aria-current="page"' if slug == "core" else "",
        "PERSONAL_CURRENT": (
            ' aria-current="page"' if slug == "personal" else ""
        ),
        "SWARM_CURRENT": ' aria-current="page"' if slug == "swarm" else "",
    }
    out = template
    for key, val in values.items():
        out = out.replace(f"{{{{{key}}}}}", val)
    leftover = re.findall(r"\{\{[A-Z0-9_]+\}\}", out)
    if leftover:
        raise ValueError(f"{slug}: unreplaced placeholders: {leftover}")
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify generated edition pages match templates/edition.html.",
    )
    args = parser.parse_args()

    template = TEMPLATE_PATH.read_text(encoding="utf-8")
    stale = []
    for slug, meta in EDITIONS.items():
        rendered = render_edition(template, slug, meta)
        target = ROOT / slug / "index.html"
        if args.check:
            current = (
                target.read_text(encoding="utf-8") if target.exists() else None
            )
            if current != rendered:
                stale.append(str(target.relative_to(ROOT)))
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(rendered, encoding="utf-8")

    if stale:
        print(
            "Out-of-date generated pages (run scripts/render.py): "
            + ", ".join(stale),
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
