// 时间显示的单一真源(需求 3):后端一律输出 UTC/RFC3339,这里统一按浏览器本地时区格式化。
// 约定:凡展示后端时间戳(generated_at / ts / synced_at / 趋势桶)都走这两个函数,
// 不再在各自组件里各写各的 toLocaleString,避免时区口径再次分叉。

// fmtTs:完整日期时间(浏览器本地),用于事件表、下发时间等。
export function fmtTs(ts) {
  if (!ts) return '—'
  const d = new Date(ts)
  if (Number.isNaN(d.getTime())) return String(ts)
  return d.toLocaleString()
}

const pad = (n) => String(n).padStart(2, '0')

// fmtBucket:趋势图 x 轴标签(浏览器本地)。
//   unit==='hour' → "MM-DD HH:mm"(跨天,需要日期);
//   其余(分钟)  → "HH:mm"。
export function fmtBucket(ts, unit) {
  if (!ts) return ''
  const d = new Date(ts)
  if (Number.isNaN(d.getTime())) return String(ts)
  if (unit === 'hour') {
    return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`
  }
  return `${pad(d.getHours())}:${pad(d.getMinutes())}`
}
