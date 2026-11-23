(() => {
  const REPO = "https://github.com/diodesign/diosix";
  const ed = document.body.dataset.edition;
  const LABELS = { core: "Core", personal: "Personal", swarm: "Swarm" };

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

  async function hydrateRelease() {
    if (!ed || !LABELS[ed]) return;
    try {
      const api = `${REPO.replace("github.com", "api.github.com/repos")}/releases/latest`;
      const res = await fetch(api, {
        headers: { Accept: "application/vnd.github+json" },
      });
      if (!res.ok) return;
      const data = await res.json();
      const assets = Array.isArray(data.assets) ? data.assets : [];

      const pill = document.getElementById("release-pill");
      if (pill && data.tag_name) pill.textContent = `${data.tag_name} · riscv64`;

      const tar = assets.find((a) =>
        a.name.startsWith("diosix-") &&
        a.name.includes(`-${ed}-`) &&
        a.name.endsWith(".tar.xz"),
      );
      const sha = assets.find((a) => tar && a.name === `${tar.name}.sha256`);

      if (tar) {
        const dlBtn = document.getElementById("dl-primary");
        const fnEl = document.getElementById("dl-filename");
        const unpackEl = document.querySelector("[data-unpack-cmd]");
        const mib = Math.round(tar.size / (1024 * 1024));
        const dir = tar.name.replace(/\.tar\.xz$/, "");
        if (dlBtn) {
          dlBtn.href = tar.browser_download_url;
          dlBtn.textContent = `Download Diosix ${LABELS[ed]} (${mib} MiB)`;
        }
        if (fnEl) fnEl.textContent = tar.name;
        if (unpackEl) {
          unpackEl.textContent = `sha256sum -c ${tar.name}.sha256\ntar -xf ${tar.name} && cd ${dir}`;
        }
      }

      const shaEl = document.getElementById("dl-sha");
      if (shaEl && sha) shaEl.href = sha.browser_download_url;

      const sdk = assets.find((a) =>
        a.name.startsWith("libdiosix-") && a.name.endsWith(".tar.xz"),
      );
      const sdkEl = document.querySelector("[data-dl='sdk']");
      if (sdkEl && sdk) {
        sdkEl.href = sdk.browser_download_url;
        sdkEl.textContent = `${sdk.name} (${(sdk.size / (1024 * 1024)).toFixed(1)} MiB)`;
      }
    } catch {
      /* Fallback /releases/latest links remain intact. */
    }
  }

  hydrateRelease();
})();
