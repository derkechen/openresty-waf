<template>
  <span class="itip" @mouseenter="scheduleShow" @mouseleave="scheduleHide">
    <button
      type="button"
      class="itip-badge"
      :class="{ 'is-open': open }"
      :aria-label="label"
      @click.stop="toggle"
      @focus="show"
      @blur="scheduleHide"
    >?</button>
    <teleport to="body">
      <div
        v-if="open"
        ref="pop"
        class="itip-pop"
        :style="style"
        @mouseenter="cancelHide"
        @mouseleave="scheduleHide"
        v-html="html"
      ></div>
    </teleport>
  </span>
</template>

<script>
// 通用「?」说明徽标:鼠标移入 / 点击 / 键盘聚焦时在附近浮出说明(支持 HTML)。
// 用 fixed 定位并 teleport 到 body,避免被模态框 overflow:auto 裁切;
// 靠近视口边缘时自动上翻 / 左右收敛。
export default {
  name: 'InfoTip',
  props: {
    // 说明内容,允许内嵌 <b>/<code>/<br> 等简单标签。
    html: { type: String, required: true },
    label: { type: String, default: '查看说明' },
  },
  data() {
    return { open: false, style: {}, hideTimer: null, showTimer: null }
  },
  mounted() {
    window.addEventListener('scroll', this.close, true)
    window.addEventListener('resize', this.close)
    document.addEventListener('click', this.onDocClick)
    document.addEventListener('keydown', this.onKey)
  },
  beforeUnmount() {
    this.clearTimers()
    window.removeEventListener('scroll', this.close, true)
    window.removeEventListener('resize', this.close)
    document.removeEventListener('click', this.onDocClick)
    document.removeEventListener('keydown', this.onKey)
  },
  methods: {
    clearTimers() {
      if (this.hideTimer) { clearTimeout(this.hideTimer); this.hideTimer = null }
      if (this.showTimer) { clearTimeout(this.showTimer); this.showTimer = null }
    },
    scheduleShow() {
      if (this.hideTimer) { clearTimeout(this.hideTimer); this.hideTimer = null }
      if (!this.open && !this.showTimer) {
        this.showTimer = setTimeout(() => { this.showTimer = null; this.show() }, 80)
      }
    },
    scheduleHide() {
      if (this.showTimer) { clearTimeout(this.showTimer); this.showTimer = null }
      if (this.hideTimer) clearTimeout(this.hideTimer)
      this.hideTimer = setTimeout(() => { this.hideTimer = null; this.open = false }, 140)
    },
    cancelHide() {
      if (this.hideTimer) { clearTimeout(this.hideTimer); this.hideTimer = null }
    },
    show() {
      this.cancelHide()
      this.open = true
      this.$nextTick(this.place)
    },
    toggle() {
      if (this.open) this.open = false
      else this.show()
    },
    close() {
      this.open = false
    },
    onDocClick(e) {
      if (!this.open) return
      if (this.$el.contains(e.target)) return
      const pop = this.$refs.pop
      if (pop && pop.contains(e.target)) return
      this.open = false
    },
    onKey(e) {
      if (e.key === 'Escape') this.open = false
    },
    place() {
      const pop = this.$refs.pop
      const badge = this.$el.querySelector('.itip-badge')
      if (!pop || !badge) return
      const r = badge.getBoundingClientRect()
      const vw = window.innerWidth
      const vh = window.innerHeight
      const pw = pop.offsetWidth
      const ph = pop.offsetHeight
      const gap = 8
      // 水平:默认与徽标左对齐,超出右边界则收敛,再超出则贴左。
      let left = r.left
      if (left + pw + gap > vw) left = vw - pw - gap
      if (left < gap) left = gap
      // 垂直:默认在徽标下方,放不下则翻到上方。
      let top = r.bottom + gap
      if (top + ph + gap > vh) top = r.top - ph - gap
      if (top < gap) top = gap
      this.style = { left: left + 'px', top: top + 'px' }
    },
  },
}
</script>
