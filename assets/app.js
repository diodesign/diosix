(() => {
  document.documentElement.classList.add("js-ready");

  const REPO = "https://github.com/diodesign/diosix";
  const reducedMotion = window.matchMedia(
    "(prefers-reduced-motion: reduce)",
  ).matches;

  /* 01. Relative CID & use-case explorer */
  const SCENES = window.DIOSIX_SCENES || {};
  const sceneEls = document.querySelectorAll(".tree-scene[data-scene]");
  const caseBtns = document.querySelectorAll("[data-tree-case]");
  const readout = document.getElementById("cid-readout");
  let curScene = "swarm";

  function traceEdge(edge) {
    if (reducedMotion || typeof edge.getTotalLength !== "function") return;
    const len = edge.getTotalLength();
    edge.style.strokeDasharray = String(len);
    edge.style.strokeDashoffset = String(len);
    edge.getBoundingClientRect();
    edge.style.strokeDashoffset = "0";
  }

  function selectNode(id, animate = true) {
    const sceneData = SCENES[curScene];
    const activeScene = document.querySelector(
      `.tree-scene[data-scene="${curScene}"]`,
    );
    if (!sceneData || !activeScene) return;
    const view = sceneData.perspectives[id];
    if (!view) return;

    activeScene.querySelectorAll(".tree-node[data-node]").forEach((el) => {
      const nid = el.dataset.node;
      el.classList.remove("is-self", "is-parent", "is-child", "is-opaque");
      el.classList.add(view.roles[nid]);
      el.setAttribute("aria-pressed", String(nid === id));
      const label = el.querySelector(".node-cid");
      if (label) label.textContent = view.cids[nid];
    });
    activeScene.querySelectorAll(".tree-edge[id]").forEach((edge) => {
      const active = view.edges.includes(edge.id);
      edge.classList.toggle("is-active", active);
      edge.classList.toggle("is-dim", !active);
      if (active && edge.parentNode) edge.parentNode.appendChild(edge);
      if (active && animate) {
        traceEdge(edge);
      } else {
        edge.style.strokeDasharray = "";
        edge.style.strokeDashoffset = "";
      }
    });
    const barrier = activeScene.querySelector(".tree-barrier");
    if (barrier) barrier.classList.toggle("is-highlighted", view.barrier);
    if (readout) readout.textContent = view.text;
  }

  function setTreeScene(name, syncThumbs = true) {
    if (!SCENES[name]) return;
    curScene = name;
    sceneEls.forEach((sc) => {
      const active = sc.dataset.scene === name;
      sc.classList.toggle("is-active", active);
      sc.querySelectorAll(".tree-node[data-node]").forEach((node) => {
        node.setAttribute("tabindex", active ? "0" : "-1");
      });
    });
    caseBtns.forEach((btn) =>
      btn.setAttribute("aria-pressed", String(btn.dataset.treeCase === name)),
    );
    if (syncThumbs) syncAllThumbs();
    selectNode(SCENES[name].defaultNode, false);
  }

  sceneEls.forEach((sc) => {
    sc.querySelectorAll(".tree-node[data-node]").forEach((node) => {
      node.addEventListener("click", () => selectNode(node.dataset.node, true));
      node.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          selectNode(node.dataset.node, true);
        }
      });
    });
  });

  caseBtns.forEach((btn) =>
    btn.addEventListener("click", () => setTreeScene(btn.dataset.treeCase)),
  );

  /* 02. Sliding thumb helper for segmented tracks */
  function moveSegThumb(track) {
    const thumb = track.querySelector(".seg-thumb");
    const active = track.querySelector("[aria-pressed='true']");
    if (!thumb || !active) return;
    thumb.style.width = `${active.offsetWidth}px`;
    thumb.style.transform = `translateX(${active.offsetLeft}px)`;
  }

  const segTracks = document.querySelectorAll("[data-seg-track]");
  function syncAllThumbs() {
    segTracks.forEach(moveSegThumb);
  }

  /* 03. Deployment matrix edition switcher & copy buttons */
  const DEPLOY_EDITIONS = {
    core: {
      label: "Core",
      tar: "diosix-26.1-core-riscv64.tar.xz",
      install: "dsx host install --disk /dev/nvme0n1 --edition core --hostname core-01",
      build: "./scripts/build.sh -Dedition=core run",
    },
    personal: {
      label: "Personal",
      tar: "diosix-26.1-personal-riscv64.tar.xz",
      install: "dsx host install --disk /dev/nvme0n1 --edition personal --personal-image /var/lib/diosix/images/desktop.img --dma-trusted --auto-start",
      build: "./scripts/build.sh -Dedition=personal run-personal",
    },
    swarm: {
      label: "Swarm",
      tar: "diosix-26.1-swarm-riscv64.tar.xz",
      install: "dsx host install --disk /dev/nvme0n1 --edition swarm --stewards --standby-root",
      build: "./scripts/build.sh -Dedition=swarm run-swarm",
    },
  };

  function unpackCmd(tarName) {
    const dir = tarName.replace(/\.tar\.xz$/, "");
    return `tar -xf ${tarName} && cd ${dir} && sha256sum -c SHA256SUMS`;
  }

  let curEd = "swarm";
  const edBtns = document.querySelectorAll("[data-select-ed]");
  const edLabelEls = document.querySelectorAll("[data-ed-label]");
  const edCmdEls = document.querySelectorAll("[data-ed-cmd]");

  function applyDeployText(cfg) {
    edLabelEls.forEach((el) => {
      el.textContent = cfg.label;
    });
    edCmdEls.forEach((el) => {
      const kind = el.dataset.edCmd;
      el.textContent = kind === "unpack" ? unpackCmd(cfg.tar) : cfg[kind];
      el.classList.remove("is-updating");
    });
  }

  function renderDeploy(flash = true) {
    const cfg = DEPLOY_EDITIONS[curEd] || DEPLOY_EDITIONS.swarm;
    edBtns.forEach((b) =>
      b.setAttribute("aria-pressed", String(b.dataset.selectEd === curEd)),
    );
    syncAllThumbs();
    if (flash && !reducedMotion && edCmdEls.length) {
      edCmdEls.forEach((el) => el.classList.add("is-updating"));
      setTimeout(() => applyDeployText(cfg), 90);
    } else {
      applyDeployText(cfg);
    }
  }

  edBtns.forEach((btn) =>
    btn.addEventListener("click", () => {
      curEd = btn.dataset.selectEd;
      renderDeploy(true);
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

  /* 04. stable / devel branch switcher for GitHub docs */
  const branchBtns = document.querySelectorAll("[data-doc-branch]");
  const docLinks = document.querySelectorAll("a[data-doc-path]");

  function setDocBranch(branch) {
    branchBtns.forEach((b) =>
      b.setAttribute("aria-pressed", String(b.dataset.docBranch === branch)),
    );
    docLinks.forEach((a) => {
      a.href = `${REPO}/blob/${branch}/${a.dataset.docPath}`;
    });
    syncAllThumbs();
  }

  branchBtns.forEach((btn) =>
    btn.addEventListener("click", () => setDocBranch(btn.dataset.docBranch)),
  );

  /* 05. Adaptive masthead theme, nav hairline, & one-shot reveals */
  const header = document.getElementById("site-header");
  const hero = document.getElementById("welcome");
  const nav = document.querySelector(".site-nav");
  const navInd = document.getElementById("nav-indicator");
  const navLinks = nav ? nav.querySelectorAll("a[href^='#']") : [];
  let activeNavId = "";

  function syncNavIndicator() {
    if (!navInd || !activeNavId) {
      if (navInd) navInd.classList.remove("is-visible");
      return;
    }
    const target = nav.querySelector(`a[href="#${activeNavId}"]`);
    navLinks.forEach((a) => a.classList.toggle("is-current", a === target));
    if (!target || target.offsetParent === null) {
      navInd.classList.remove("is-visible");
      return;
    }
    navInd.classList.add("is-visible");
    navInd.style.transform =
      `translateX(${target.offsetLeft}px) scaleX(${target.offsetWidth})`;
  }

  if ("IntersectionObserver" in window) {
    if (header && hero) {
      new IntersectionObserver(
        (entries) => {
          entries.forEach((entry) => {
            header.classList.toggle("is-on-hero", entry.isIntersecting);
            if (entry.isIntersecting && entry.intersectionRatio > 0.45) {
              activeNavId = "";
              syncNavIndicator();
            }
          });
        },
        { rootMargin: "-52px 0px 0px 0px", threshold: [0.05, 0.45] },
      ).observe(hero);
    }

    const tracked = ["architecture", "editions", "docs"]
      .map((id) => document.getElementById(id))
      .filter(Boolean);
    const navIo = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            activeNavId = entry.target.id;
            syncNavIndicator();
          }
        });
      },
      { rootMargin: "-35% 0px -50% 0px", threshold: 0 },
    );
    tracked.forEach((el) => navIo.observe(el));

    const revealIo = new IntersectionObserver(
      (entries, observer) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            entry.target.classList.add("is-visible");
            observer.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.08 },
    );
    document
      .querySelectorAll(".stage-reveal")
      .forEach((el) => revealIo.observe(el));
  } else {
    document
      .querySelectorAll(".stage-reveal")
      .forEach((el) => el.classList.add("is-visible"));
  }

  /* 06. GitHub Releases asset hydration */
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

      ["core", "personal", "swarm"].forEach((ed) => {
        const tar = assets.find((a) =>
          a.name.startsWith("diosix-") &&
          a.name.includes(`-${ed}-`) &&
          a.name.endsWith(".tar.xz"),
        );
        const sha = assets.find((a) => tar && a.name === `${tar.name}.sha256`);
        const dlEl = document.querySelector(`[data-dl="${ed}"]`);
        const shaEl = document.querySelector(`[data-sha="${ed}"]`);
        if (dlEl && tar) {
          dlEl.href = tar.browser_download_url;
          const mib = Math.round(tar.size / (1024 * 1024));
          dlEl.textContent = `Download ${DEPLOY_EDITIONS[ed].label} (${mib} MiB)`;
          DEPLOY_EDITIONS[ed].tar = tar.name;
        }
        if (shaEl && sha) shaEl.href = sha.browser_download_url;
      });
      renderDeploy(false);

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

  window.addEventListener("resize", () => {
    syncAllThumbs();
    syncNavIndicator();
  });

  const params = new URLSearchParams(window.location.search);
  const initCase = params.get("case");
  const initScene = SCENES[initCase] ? initCase : "swarm";
  const initNode = params.get("node");
  const initEd = params.get("edition");
  if (initEd && DEPLOY_EDITIONS[initEd]) curEd = initEd;
  setTreeScene(initScene, false);
  if (initNode && SCENES[initScene].perspectives[initNode]) {
    selectNode(initNode, false);
  }
  renderDeploy(false);
  requestAnimationFrame(syncAllThumbs);
  if (document.fonts && document.fonts.ready) {
    document.fonts.ready.then(() => {
      syncAllThumbs();
      syncNavIndicator();
    });
  }
  hydrateReleases();
})();
