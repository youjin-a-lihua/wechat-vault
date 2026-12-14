import { $ } from './utils.js';

export function openLightbox(src, fullSrc = '') {
  const lb = $('#lightbox');
  const img = $('#lbImg');
  const dl = $('#lbDownload');
  const tag = $('#lbBadge');
  const target = fullSrc || src;
  img.src = target;
  if (fullSrc && fullSrc !== src) {
    img.onerror = () => {
      img.onerror = null;
      img.src = src;
      if (dl) dl.href = src;
      if (tag) tag.style.display = 'none';
    };
  } else {
    img.onerror = null;
  }
  if (dl) dl.href = target;
  if (tag) tag.style.display = fullSrc ? 'inline-flex' : 'none';
  lb.classList.add('open');
}

export function initLightbox() {
  const lb = $('#lightbox');
  const close = () => {
    lb.classList.remove('open');
    $('#lbImg').src = '';
  };
  lb.addEventListener('click', e => {
    if (e.target && e.target.closest && e.target.closest('#lbToolbar')) return;
    close();
  });
  const btnClose = $('#lbClose');
  if (btnClose) btnClose.addEventListener('click', close);
  const dl = $('#lbDownload');
  if (dl) dl.addEventListener('click', e => e.stopPropagation());
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape' && lb.classList.contains('open')) close();
  });
}

export const bindLightbox = initLightbox;
