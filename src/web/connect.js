// Keep QR generation and the clipboard operation local to the administrator.
for (const button of document.querySelectorAll("button[data-copy]")) {
  const input = document.getElementById(button.dataset.copy);
  let timer;
  button.addEventListener("click", async () => {
    clearTimeout(timer);
    try {
      await navigator.clipboard.writeText(input.value);
      button.textContent = "已复制";
    } catch {
      input.focus();
      input.select();
      button.textContent = "已选中";
    }
    timer = setTimeout(() => { button.textContent = "复制"; }, 1800);
  });
}
