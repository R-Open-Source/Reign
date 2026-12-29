// SPDX-License-Identifier: AGPL-3.0-only
"use strict";

if (document.querySelector("#data-refresh")) {
  window.setTimeout(() => window.location.reload(), 1500);
}

const toggle = document.querySelector("#live-toggle");
if (toggle) {
  const status = document.querySelector("#feed-status");
  const feed = document.querySelector("#history-feed");
  let active = false;
  let pending = false;
  let timer;
  async function refresh() {
    if (pending || !active || document.hidden) return;
    if (feed.querySelector("details[open]") || feed.contains(document.activeElement)) {
      status.textContent = "查看详情时暂停刷新";
      return;
    }
    pending = true;
    try {
      const response = await fetch(location.href, {cache: "no-store", credentials: "same-origin"});
      if (!response.ok) throw new Error();
      const page = new DOMParser().parseFromString(await response.text(), "text/html");
      const updated = page.querySelector("#history-feed");
      if (!updated) throw new Error();
      if (active && !feed.querySelector("details[open]") && !feed.contains(document.activeElement)) {
        feed.replaceChildren(...updated.childNodes);
        status.textContent = new Date().toISOString().slice(11, 19) + " UTC 已刷新";
      }
    } catch {
      if (active) status.textContent = "刷新失败，请检查连接或重新登录";
    } finally {
      pending = false;
    }
  }
  toggle.addEventListener("click", () => {
    active = !active;
    toggle.setAttribute("aria-pressed", String(active));
    toggle.textContent = active ? "暂停刷新" : "自动刷新";
    if (active) {
      refresh();
      timer = setInterval(refresh, 3000);
    } else {
      clearInterval(timer);
      status.textContent = "已暂停 · UTC";
    }
  });
}
