(() => {
  const REPO = "https://github.com/diodesign/diosix";
  const RELEASES = `${REPO}/releases/latest`;
  const reducedMotion = window.matchMedia(
    "(prefers-reduced-motion: reduce)",
  ).matches;

  const EDITIONS = {
    core: {
      label: "Core",
      summary: "A minimal headless hypervisor for appliances, embedded boards, and single-host sandboxes.",
      tar: "diosix-26.1-core-riscv64.tar.xz",
      dlUrl: RELEASES,
      shaUrl: RELEASES,
      sizeMib: null,
      guideLabel: "Edition guide ↗",
      guideHref: `${REPO}/blob/stable/docs/editions.md`,
      install: "dsx host install --disk /dev/nvme0n1 --edition core --hostname core-01",
      build: "./scripts/build.sh -Dedition=core run",
      showDmaNote: false,
    },
    personal: {
      label: "Personal",
      summary: "A small SSH management virtual machine paired with a swappable direct-hardware desktop VM.",
      tar: "diosix-26.1-personal-riscv64.tar.xz",
      dlUrl: RELEASES,
      shaUrl: RELEASES,
      sizeMib: null,
      guideLabel: "DMA security ↗",
      guideHref: `${REPO}/blob/stable/docs/security.md#direct-device-passthrough-and-dma-security`,
      install: "dsx host install --disk /dev/nvme0n1 --edition personal --personal-image /var/lib/diosix/images/desktop.img --dma-trusted --auto-start",
      build: "./scripts/build.sh -Dedition=personal run-personal",
      showDmaNote: true,
    },
    swarm: {
      label: "Swarm",
      summary: "Self-orchestrating multi-VM and multi-host fleets guarded by M-mode consensus.",
      tar: "diosix-26.1-swarm-riscv64.tar.xz",
      dlUrl: RELEASES,
      shaUrl: RELEASES,
      sizeMib: null,
      guideLabel: "Compare editions ↗",
      guideHref: `${REPO}/blob/stable/docs/editions.md`,
      install: "dsx host install --disk /dev/nvme0n1 --edition swarm --stewards --standby-root",
      build: "./scripts/build.sh -Dedition=swarm run-swarm",
      showDmaNote: false,
    },
  };

  function unpackCmd(tarName) {
    const dir = tarName.replace(/\.tar\.xz$/, "");
    return `tar -xf ${tarName} && cd ${dir} && sha256sum -c SHA256SUMS`;
  }

  const segTracks = document.querySelectorAll("[data-seg-track]");
  function moveSegThumb(track) {
    const thumb = track.querySelector(".seg-thumb");
    const active = track.querySelector("[aria-pressed='true']");
    if (!thumb || !active) return;
    thumb.style.width = `${active.offsetWidth}px`;
    thumb.style.transform = `translateX(${active.offsetLeft}px)`;
  }

  function syncAllThumbs() {
    segTracks.forEach(moveSegThumb);
  }

  const params = new URLSearchParams(window.location.search);
  const reqEd = params.get("edition");
  let curEd = EDITIONS[reqEd] ? reqEd : "core";

  const edBtns = document.querySelectorAll("[data-select-ed]");
  const titleEl = document.getElementById("get-title");
  const summaryEl = document.getElementById("get-summary");
  const fileEl = document.getElementById("dl-filename");
  const primaryEl = document.getElementById("dl-primary");
  const shaEl = document.getElementById("dl-sha");
  const guideEl = document.getElementById("dl-guide");
  const dmaNoteEl = document.getElementById("personal-note");
  const edLabelEls = document.querySelectorAll("[data-ed-label]");
  const edCmdEls = document.querySelectorAll("[data-ed-cmd]");

  function applyCommands(cfg) {
    edLabelEls.forEach((el) => {
      el.textContent = cfg.label;
    });
    edCmdEls.forEach((el) => {
      const kind = el.dataset.edCmd;
      el.textContent = kind === "unpack" ? unpackCmd(cfg.tar) : cfg[kind];
      el.classList.remove("is-updating");
    });
  }

  function render(flash = true) {
    const cfg = EDITIONS[curEd] || EDITIONS.core;
    edBtns.forEach((b) =>
      b.setAttribute("aria-pressed", String(b.dataset.selectEd === curEd)),
    );
    syncAllThumbs();

    document.title = `Get Diosix ${cfg.label} — Diosix`;
    if (titleEl) titleEl.textContent = `Get Diosix ${cfg.label}`;
    if (summaryEl) summaryEl.textContent = cfg.summary;
    if (fileEl) fileEl.textContent = cfg.tar;
    if (primaryEl) {
      primaryEl.href = cfg.dlUrl;
      primaryEl.textContent = cfg.sizeMib
        ? `Download ${cfg.label} (${cfg.sizeMib} MiB)`
        : `Download ${cfg.label} archive`;
    }
    if (shaEl) shaEl.href = cfg.shaUrl;
    if (guideEl) {
      guideEl.textContent = cfg.guideLabel;
      guideEl.href = cfg.guideHref;
    }
    if (dmaNoteEl) dmaNoteEl.hidden = !cfg.showDmaNote;

    if (flash && !reducedMotion && edCmdEls.length) {
      edCmdEls.forEach((el) => el.classList.add("is-updating"));
      setTimeout(() => applyCommands(cfg), 90);
    } else {
      applyCommands(cfg);
    }
  }

  edBtns.forEach((btn) =>
    btn.addEventListener("click", () => {
      const next = btn.dataset.selectEd;
      if (!EDITIONS[next] || next === curEd) return;
      curEd = next;
      render(true);
      try {
        window.history.replaceState(null, "", `?edition=${curEd}`);
      } catch {
        /* Ignore history failures in restricted contexts. */
      }
    }),
  );

  document.querySelectorAll("button[data-copy]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const wrap = btn.closest(".cmd-line");
      const code = wrap ? wrap.querySelector("code") : null;
      const text = code ? code.textContent.trim() : "";
      if (!text) return;
      try {
        await navigator.clipboard.writeText(text);
        btn.textContent = "Copied";
      } catch {
        btn.textContent = "Select";
      }
      setTimeout(() => {
        btn.textContent = "Copy";
      }, 1500);
    });
  });

  async function hydrateReleases() {
    try {
      const res = await fetch(`${REPO.replace("github.com", "api.github.com/repos")}/releases/latest`, {
        headers: { Accept: "application/vnd.github+json" },
      });
      if (!res.ok) return;
      const data = await res.json();
      const assets = Array.isArray(data.assets) ? data.assets : [];
      const pill = document.getElementById("release-pill");
      if (pill && data.tag_name) pill.textContent = `${data.tag_name} (riscv64)`;

      Object.keys(EDITIONS).forEach((ed) => {
        const tar = assets.find((a) =>
          a.name.startsWith("diosix-") &&
          a.name.includes(`-${ed}-`) &&
          a.name.endsWith(".tar.xz"),
        );
        const sha = assets.find((a) => tar && a.name === `${tar.name}.sha256`);
        if (tar) {
          EDITIONS[ed].tar = tar.name;
          EDITIONS[ed].dlUrl = tar.browser_download_url;
          EDITIONS[ed].sizeMib = Math.round(tar.size / (1024 * 1024));
        }
        if (sha) EDITIONS[ed].shaUrl = sha.browser_download_url;
      });
      render(false);

      const sdk = assets.find((a) =>
        a.name.startsWith("libdiosix-") && a.name.endsWith(".tar.xz"),
      );
      const sdkEl = document.querySelector("[data-dl='sdk']");
      if (sdkEl && sdk) {
        sdkEl.href = sdk.browser_download_url;
        sdkEl.textContent = `${sdk.name} (${(sdk.size / (1024 * 1024)).toFixed(1)} MiB)`;
      }
    } catch {
      /* Fallback /releases/latest URLs remain intact. */
    }
  }

  window.addEventListener("resize", syncAllThumbs);
  render(false);
  requestAnimationFrame(syncAllThumbs);
  if (document.fonts && document.fonts.ready) {
    document.fonts.ready.then(syncAllThumbs);
  }
  hydrateReleases();
})();
