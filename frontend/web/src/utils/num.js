// 大盘类页面的数字展示口径(安全态势、仪表盘等共用)。
// 约定:卡片里的大数用紧凑单位(k/M)贴近视觉参考,悬浮 title 与明细处再给完整值。

// fmtInt:完整千分位;非数字返回破折号,避免把 undefined 渲染成 "NaN"。
export function fmtInt(n) {
  const v = Number(n)
  if (n === null || n === undefined || !Number.isFinite(v)) return '—'
  return v.toLocaleString()
}

function trimTail(x) {
  return x.toFixed(1).replace(/\.0$/, '')
}

// fmtCompact:1234 -> 1.2k,1560000 -> 1.6M。小于 1000 直接取整。
export function fmtCompact(n) {
  const v = Number(n)
  if (n === null || n === undefined || !Number.isFinite(v)) return '—'
  const abs = Math.abs(v)
  if (abs < 1000) return String(Math.round(v))
  if (abs < 1e6) return trimTail(v / 1e3) + 'k'
  if (abs < 1e9) return trimTail(v / 1e6) + 'M'
  return trimTail(v / 1e9) + 'B'
}

// fmtPct:比率百分比;分母为 0/缺失时返回破折号(而不是误导性的 0%)。
export function fmtPct(num, den, digits = 2) {
  const a = Number(num)
  const b = Number(den)
  if (!Number.isFinite(a) || !Number.isFinite(b) || b <= 0) return '—'
  return ((a / b) * 100).toFixed(digits) + '%'
}

// fmtRate:速率(如 QPS)。小于 1 时保留两位,否则一位。
export function fmtRate(v, big = 1, small = 2) {
  const n = Number(v)
  if (!Number.isFinite(n)) return '—'
  return n.toFixed(n > 0 && n < 1 ? small : big)
}
