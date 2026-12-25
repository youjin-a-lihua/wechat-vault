import { state } from './state.js';

export const $ = (sel, root = document) => root.querySelector(sel);
export const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

export function esc(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export function escRe(s) {
  return String(s ?? '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function fmtTime(ts, shortToday = true) {
  if (!ts) return '';
  const d = new Date(ts * 1000);
  const now = new Date();
  const p = n => String(n).padStart(2, '0');
  const hm = `${p(d.getHours())}:${p(d.getMinutes())}`;
  if (d.toDateString() === now.toDateString()) return shortToday ? hm : `今天 ${hm}`;
  if (d.getFullYear() === now.getFullYear()) {
    return shortToday ? `${d.getMonth() + 1}/${d.getDate()}` : `${d.getMonth() + 1}/${d.getDate()} ${hm}`;
  }
  return shortToday
    ? `${d.getFullYear()}/${d.getMonth() + 1}/${d.getDate()}`
    : `${d.getFullYear()}/${d.getMonth() + 1}/${d.getDate()} ${hm}`;
}

export function fmtClock(ts) {
  const d = new Date(ts * 1000);
  const p = n => String(n).padStart(2, '0');
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

export function dayKey(ts) {
  const d = new Date((ts || 0) * 1000);
  const p = n => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
}

export function fmtDay(dayOrTs) {
  const day = typeof dayOrTs === 'number' ? dayKey(dayOrTs) : String(dayOrTs || '');
  if (!day) return '';
  const today = dayKey(Date.now() / 1000);
  const yest = dayKey(Date.now() / 1000 - 86400);
  if (day === today) return '今天';
  if (day === yest) return '昨天';
  const [y, m, d] = day.split('-');
  return `${y}年${Number(m)}月${Number(d)}日`;
}

export function fmtBytes(bytes) {
  const n = Number(bytes || 0);
  if (!Number.isFinite(n) || n <= 0) return '0 B';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export const fmtSize = fmtBytes;

export function safeUrl(u) {
  const s = String(u || '').trim();
  if (!s || s.includes('\\') || /[\x00-\x1f]/.test(s)) return '';
  if (s.startsWith('/') && !s.startsWith('//')) return s;
  if (/^https?:\/\//i.test(s)) return s;
  return '';
}

export function hashHue(name) {
  let h = 0;
  for (let i = 0; i < (name || '').length; i++) {
    h = (h * 31 + name.charCodeAt(i)) >>> 0;
  }
  return h % 360;
}

export function initial(name) {
  const s = (name || '?').trim();
  if (!s) return '?';
  const parts = s.split(/\s+/);
  if (parts.length >= 2 && /[A-Za-z]/.test(parts[0][0])) {
    return (parts[0][0] + parts[1][0]).toUpperCase();
  }
  return Array.from(s)[0];
}

export const initials = initial;

export function avatarHTML(name, cls = 'avatar', avatarUsername = '') {
  const label = name || avatarUsername || '?';
  const uname = (avatarUsername || '').trim();
  const hue = hashHue(uname || label);
  const keys = state.avatarKeys;
  const matched = Boolean(
    keys && ((uname && keys.has(uname)) || (name && keys.has(name)))
  );
  let img = '';
  if (matched) {
    const qs = new URLSearchParams();
    if (uname) qs.set('username', uname);
    if (name) qs.set('name', name);
    img = `<img src="/api/avatar?${qs.toString()}" alt="" loading="lazy" decoding="async" onerror="this.remove()">`;
  }
  return `<div class="${cls}" style="background:hsl(${hue},34%,48%)">${esc(initial(label))}${img}</div>`;
}

export const TYPE_ICON = {
  text: '文本',
  image: '图片',
  voice: '语音',
  video: '视频',
  file: '文件',
  emoji: '表情',
  link: '链接',
  quote: '引用',
  miniprogram: '小程序',
  channels: '视频号',
  chat_history: '聊天记录',
  location: '位置',
  card: '名片',
  transfer: '转账',
  redpacket: '红包',
  system: '系统',
  other: '其他',
};

const WECHAT_EMOJI_MAP = {
  '[微笑]': '🙂', '[撇嘴]': '😒', '[色]': '😍', '[发呆]': '😳', '[得意]': '😎',
  '[流泪]': '😢', '[害羞]': '😊', '[闭嘴]': '🤐', '[睡]': '😴', '[大哭]': '😭',
  '[尴尬]': '😅', '[发怒]': '😡', '[调皮]': '😜', '[呲牙]': '😁', '[惊讶]': '😮',
  '[难过]': '😔', '[抓狂]': '😫', '[吐]': '🤮', '[偷笑]': '🤭', '[愉快]': '😊',
  '[白眼]': '🙄', '[傲慢]': '😤', '[困]': '😪', '[惊恐]': '😱', '[流汗]': '😓',
  '[憨笑]': '😄', '[悠闲]': '😌', '[奋斗]': '💪', '[咒骂]': '🤬', '[疑问]': '❓',
  '[嘘]': '🤫', '[晕]': '😵', '[衰]': '😞', '[骷髅]': '💀', '[敲打]': '🔨',
  '[再见]': '👋', '[擦汗]': '😅', '[抠鼻]': '🤥', '[鼓掌]': '👏', '[坏笑]': '😏',
  '[左哼哼]': '😤', '[右哼哼]': '😤', '[哈欠]': '🥱', '[鄙视]': '😒', '[委屈]': '🥺',
  '[快哭了]': '🥹', '[阴险]': '😈', '[亲亲]': '😘', '[可怜]': '🥺', '[菜刀]': '🔪',
  '[西瓜]': '🍉', '[啤酒]': '🍺', '[咖啡]': '☕', '[猪头]': '🐷', '[玫瑰]': '🌹',
  '[凋谢]': '🥀', '[嘴唇]': '💋', '[爱心]': '❤️', '[心碎]': '💔', '[蛋糕]': '🎂',
  '[炸弹]': '💣', '[便便]': '💩', '[月亮]': '🌙', '[太阳]': '☀️', '[拥抱]': '🤗',
  '[强]': '👍', '[弱]': '👎', '[握手]': '🤝', '[胜利]': '✌️', '[抱拳]': '🙏',
  '[勾引]': '🤏', '[拳头]': '✊', '[OK]': '👌', '[跳跳]': '🤸', '[发抖]': '🥶',
  '[怄火]': '😡', '[转圈]': '🌀', '[嘿哈]': '😆', '[捂脸]': '🤦', '[奸笑]': '😏',
  '[机智]': '🤓', '[皱眉]': '🙁', '[耶]': '✌️', '[吃瓜]': '🍉', '[加油]': '💪',
  '[汗]': '💦', '[天啊]': '😱', '[Emm]': '🤔', '[社会社会]': '😎', '[旺柴]': '🐶',
  '[好的]': '👌', '[打脸]': '🤦', '[哇]': '🤩', '[翻白眼]': '🙄', '[666]': '👍',
  '[让我看看]': '👀', '[叹气]': '😮‍💨', '[苦涩]': '😖', '[裂开]': '🫠', '[嘴角上扬]': '😏',
  '[破涕为笑]': '😂', '[恐惧]': '😨', '[脸红]': '😳', '[无语]': '😑', '[失望]': '😞',
  '[庆祝]': '🎉', '[烟花]': '🎆', '[红包]': '🧧', '[發]': '🀄', '[合十]': '🙏',
  '[感谢]': '🙏', '[比心]': '🫶', '[抱抱]': '🫂', '[摸头]': '🫳', '[干杯]': '🍻',
  '[Smile]': '🙂', '[Facepalm]': '🤦', '[Lol]': '😂', '[Doge]': '🐶', '[ThumbsUp]': '👍',
  '[Heart]': '❤️', '[Rose]': '🌹', '[Clap]': '👏', '[Celebrate]': '🎉', '[Wow]': '🤩',
};

const EMOJI_TOKEN_RE = /\[[^\[\]\s<>]{1,12}\]/g;

function replaceWechatEmojis(escapedText) {
  return escapedText.replace(EMOJI_TOKEN_RE, tok => {
    const ch = WECHAT_EMOJI_MAP[tok];
    if (!ch) return tok;
    return `<span class="wx-emoji" title="${esc(tok)}">${ch}</span>`;
  });
}

export function linkify(text) {
  const s = String(text ?? '');
  const parts = s.split(/(https?:\/\/[^\s<>"']+)/g);
  return parts
    .map((p, i) => {
      if (i % 2 === 1) {
        return `<a href="${esc(p)}" target="_blank" rel="noopener noreferrer">${esc(p)}</a>`;
      }
      return replaceWechatEmojis(esc(p));
    })
    .join('');
}
