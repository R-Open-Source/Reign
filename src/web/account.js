// SPDX-License-Identifier: AGPL-3.0-only
// Leave the server-rendered UTC times intact when local formatting is unavailable.
const local = new Intl.DateTimeFormat('zh-CN', {
  year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hourCycle: 'h23'
});
for (const el of document.querySelectorAll('.grant time[datetime]')) {
  el.title = el.textContent;
  el.textContent = local.format(new Date(el.dateTime));
}
for (const el of document.querySelectorAll('[data-time-zone]')) {
  el.textContent = '本地时间 · ' + local.resolvedOptions().timeZone;
}
