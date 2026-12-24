(() => {
  const dialog = document.querySelector("#download");
  if (!dialog.showModal) return;

  const form = dialog.querySelector("form");
  const { edition, system, arch, version } = form.elements;
  const repo = "Thunder-077/UnEasyConnect";
  const assets = new Map();
  let initialized = false;
  const status = dialog.querySelector("#download-status");
  const options = dialog.querySelector("#download-options");
  let loading = false;

  function packageName(tag, os, cpu, desktop, files = assets) {
    const ext = os === "windows" ? "zip" : "tar.gz";
    const suffix = `_${tag}_${os}_${cpu}.${ext}`;
    if (desktop) {
      const dmg = `uneasyconnect-desktop_${tag}_darwin_${cpu}.dmg`;
      if (os === "darwin" && files.has(dmg)) return dmg;
      return "uneasyconnect-desktop" + suffix;
    }
    const cli = "uneasyconnect-cli" + suffix;
    // Older releases omitted the CLI marker.
    return files.has(cli) ? cli : "uneasyconnect" + suffix;
  }

  function render() {
    const mac = system.value === "darwin";
    const desktop = edition.value === "desktop";
    const name = packageName(version.value, system.value, arch.value, desktop);
    const base = `https://github.com/${repo}/releases/download/${version.value}/`;
    const size = assets.get(name);
    dialog.querySelector("#arm-label").textContent = mac ? "Apple 芯片" : "ARM 处理器";
    dialog.querySelector("#x64-label").textContent = mac ? "Intel 芯片" : "Intel / AMD";
    dialog.querySelector(".download-file").textContent = name;
    const link = dialog.querySelector("#download-file");
    link.href = base + name;
    link.textContent =
      "下载" + (desktop ? "桌面版" : "命令行版") + (size ? ` · ${(size / 1048576).toFixed(1)} MB` : "");
    dialog.querySelector("#dmg-install").hidden = !name.endsWith(".dmg");
    dialog.querySelector("#checksums").href = base + "SHA256SUMS";
  }

  async function loadVersions() {
    loading = true;
    status.textContent = "正在获取发布版本…";
    try {
      const response = await fetch(`https://api.github.com/repos/${repo}/releases`);
      if (!response.ok) throw new Error("Release list unavailable");
      const releases = await response.json();
      const tags = [];
      for (const release of releases) {
        const tag = release.tag_name;
        if (release.draft || release.prerelease || !/^v\d+\.\d+\.\d+$/.test(tag)) continue;
        const files = new Map(release.assets.map((file) => [file.name, file.size]));
        if (!files.has("SHA256SUMS")) continue;
        const complete = ["darwin", "windows", "linux"].every((os) =>
          ["amd64", "arm64"].every((cpu) =>
            [false, true].every((isDesktop) => files.has(packageName(tag, os, cpu, isDesktop, files)))
          )
        );
        if (!complete) continue;
        tags.push(tag);
        for (const [name, size] of files) assets.set(name, size);
      }
      if (!tags.length) {
        status.textContent = "暂无可下载的正式版，可先下载源码。";
        return;
      }
      version.replaceChildren(...tags.map((tag) => new Option(tag, tag)));
      render();
      options.hidden = false;
      status.hidden = true;
      dialog.querySelector("#source-download").hidden = true;
      dialog.querySelector("#checksums").hidden = false;
    } catch {
      status.textContent = "无法获取版本列表，请前往 GitHub 查看所有版本。";
    } finally {
      loading = false;
    }
  }

  document.querySelector("#open-download").addEventListener("click", (event) => {
    if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    if (!initialized) {
      initialized = true;
      const platform = navigator.userAgentData?.platform || navigator.platform;
      if (/win/i.test(platform)) system.value = "windows";
      else if (/linux/i.test(platform) && !/Android/.test(navigator.userAgent)) system.value = "linux";
      arch.value = system.value === "darwin" || /arm64|aarch64/i.test(platform) ? "arm64" : "amd64";
    }
    if (options.hidden && !loading) loadVersions();
    dialog.showModal();
  });
  form.addEventListener("change", (event) => {
    if (event.target.name === "system") arch.value = system.value === "darwin" ? "arm64" : "amd64";
    render();
  });
  dialog.addEventListener("click", (event) => {
    if (event.target === dialog) dialog.close();
  });
})();
