'use strict'
const form = document.querySelector('#offline')
const statusLine = document.querySelector('#progress')
let uploading = false
if (form) {
  const select = form.querySelector('#select-package')
  const file = form.querySelector('#bundle')
  select.addEventListener('click', () => file.click())
  file.addEventListener('change', async () => {
    const packageFile = file.files[0]
    if (!packageFile) return
    uploading = true
    select.disabled = true
    statusLine.textContent = '正在上传并验证签名…'
    try {
      const response = await fetch('/admin/services/upload', {
        method: 'POST', body: packageFile,
        headers: {'X-Reign-CSRF': form.elements.csrf.value, 'Content-Type': 'application/octet-stream'}
      })
      if (!response.ok) {
        const doc = new DOMParser().parseFromString(await response.text(), 'text/html')
        statusLine.textContent = doc.querySelector('.lead')?.textContent || '上传未完成，请检查账号权限和文件大小。'
        return
      }
      const result = await response.json()
      location.assign('/admin/services?preview=' + encodeURIComponent(result.preview))
    } catch {
      statusLine.textContent = '上传中断，请重试。'
    } finally {
      file.value = ''
      select.disabled = false
      uploading = false
    }
  })
}
if (document.querySelector('#task-refresh, #catalog-refresh')) {
  setInterval(() => {
    if (!uploading && !document.hidden && !document.querySelector('details[open]')) location.reload()
  }, document.querySelector('#task-refresh') ? 2000 : 5000)
}
