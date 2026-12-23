/* Shared progressive enhancements for technical articles, playbook chapters,
 * research/project briefs, and lab topology diagrams:
 * 1. Heading anchor links (#)
 * 2. Scrollable table wrappers
 * 3. Callouts (Note / Warning / OPSEC)
 * 4. Blueprint Diagram Plates (dot-grid canvas, sage box/arrow tinting, Copy + Expand)
 * 5. Image figures with click-to-expand Lightbox
 */

const BOX_OR_FLOW_REGEX = /[┌┐└┘├┤─│┬┴┼▼▲►◄]|──>|←ALPC→|\s↓\s|\n\s*↓\s*\n/;

function getOrCreateLightbox() {
  let lb = document.getElementById('diagram-lightbox') as HTMLDialogElement | null;
  if (lb) return lb;

  lb = document.createElement('dialog');
  lb.id = 'diagram-lightbox';
  lb.className = 'diagram-lightbox';
  lb.innerHTML = `
    <div class="diagram-lightbox-panel">
      <div class="diagram-lightbox-bar">
        <span class="diagram-lightbox-title">Diagram</span>
        <button type="button" class="diagram-lightbox-close" aria-label="Close expanded view">Close (Esc)</button>
      </div>
      <div class="diagram-lightbox-body"></div>
    </div>
  `;

  lb.querySelector('.diagram-lightbox-close')?.addEventListener('click', () => lb?.close());
  lb.addEventListener('click', (e) => {
    if (e.target === lb) lb?.close();
  });

  document.body.appendChild(lb);
  return lb;
}

function openLightbox(title: string, node: HTMLElement) {
  const lb = getOrCreateLightbox();
  const titleEl = lb.querySelector('.diagram-lightbox-title');
  const bodyEl = lb.querySelector('.diagram-lightbox-body');
  if (titleEl) titleEl.textContent = title;
  if (bodyEl) {
    bodyEl.innerHTML = '';
    bodyEl.appendChild(node);
  }
  if (!lb.open) lb.showModal();
}

function escapeHtml(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function tintDiagramHtml(raw: string): string {
  const escaped = escapeHtml(raw);
  return escaped.replace(
    /([┌┐└┘├┤─│┬┴┼▼▲►◄→←↑↓]+|──&gt;|&lt;──|&lt;-&gt;)/g,
    '<span class="diag-glyph">$1</span>'
  );
}

export function buildBlueprintPlate(rawText: string, label: string): HTMLElement {
  const plate = document.createElement('div');
  plate.className = 'diagram-plate';

  const bar = document.createElement('div');
  bar.className = 'diagram-plate-bar';

  const titleWrap = document.createElement('span');
  titleWrap.className = 'diagram-plate-label';
  titleWrap.textContent = label;

  const actions = document.createElement('div');
  actions.className = 'diagram-plate-actions';

  const copyBtn = document.createElement('button');
  copyBtn.type = 'button';
  copyBtn.className = 'diagram-plate-btn';
  copyBtn.textContent = 'Copy';
  copyBtn.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(rawText);
      copyBtn.textContent = 'Copied';
      setTimeout(() => {
        copyBtn.textContent = 'Copy';
      }, 1500);
    } catch {}
  });

  const expandBtn = document.createElement('button');
  expandBtn.type = 'button';
  expandBtn.className = 'diagram-plate-btn';
  expandBtn.textContent = 'Expand';
  expandBtn.addEventListener('click', () => {
    const pre = document.createElement('pre');
    pre.className = 'diagram-plate-pre diagram-plate-pre-lg';
    pre.innerHTML = tintDiagramHtml(rawText);
    openLightbox(label, pre);
  });

  actions.appendChild(copyBtn);
  actions.appendChild(expandBtn);
  bar.appendChild(titleWrap);
  bar.appendChild(actions);

  const canvas = document.createElement('div');
  canvas.className = 'diagram-plate-canvas';
  const pre = document.createElement('pre');
  pre.className = 'diagram-plate-pre';
  pre.innerHTML = tintDiagramHtml(rawText);
  canvas.appendChild(pre);

  plate.appendChild(bar);
  plate.appendChild(canvas);
  return plate;
}

export function enhanceTechnicalContent(container: HTMLElement | null) {
  if (!container) return;

  // 1. Heading anchor links
  container.querySelectorAll('h2[id], h3[id], h4[id]').forEach((heading) => {
    if (heading.querySelector('.heading-anchor')) return;
    const anchor = document.createElement('a');
    anchor.className = 'heading-anchor';
    anchor.href = `#${heading.id}`;
    anchor.setAttribute('aria-label', `Direct link to ${heading.textContent?.trim() || 'section'}`);
    anchor.textContent = '#';
    heading.appendChild(anchor);
  });

  // 2. Wrap markdown tables for internal horizontal scroll
  container.querySelectorAll('table').forEach((table) => {
    if (table.closest('.table-scroll')) return;
    const wrapper = document.createElement('div');
    wrapper.className = 'table-scroll';
    table.parentNode?.insertBefore(wrapper, table);
    wrapper.appendChild(table);
  });

  // 3. Callouts (Note / Warning / OPSEC)
  container.querySelectorAll('blockquote').forEach((bq) => {
    if (bq.hasAttribute('data-callout')) return;
    const text = (bq.textContent || '').trim();
    let type: 'note' | 'warning' | 'opsec' | null = null;
    let label = '';

    if (/^(opsec|operational security)\b/i.test(text)) {
      type = 'opsec';
      label = 'OPSEC';
    } else if (/^(warning|caution|important|danger|status:\s*research concept)\b/i.test(text)) {
      type = 'warning';
      label = 'Warning';
    } else if (/^(note|implementation note|why attackers care|audit clarification)\b/i.test(text)) {
      type = 'note';
      label = 'Note';
    }

    if (type) {
      bq.setAttribute('data-callout', type);
      const tag = document.createElement('span');
      tag.className = 'callout-tag';
      tag.textContent = label;
      bq.prepend(tag);
    }
  });

  // 4. Image figures with click-to-expand Lightbox
  let figIndex = 0;
  container.querySelectorAll('img').forEach((img) => {
    if (img.closest('figure')) return;
    const alt = (img.getAttribute('alt') || '').trim();
    figIndex += 1;
    const label = alt ? `Figure ${figIndex} — ${alt}` : `Figure ${figIndex}`;

    const figure = document.createElement('figure');
    figure.className = 'journal-figure diagram-image-figure';
    const parent = img.parentNode;
    if (!parent) return;
    parent.insertBefore(figure, img);
    figure.appendChild(img);

    const caption = document.createElement('figcaption');
    caption.className = 'diagram-image-caption';
    const capText = document.createElement('span');
    capText.textContent = label;
    const zoomBtn = document.createElement('button');
    zoomBtn.type = 'button';
    zoomBtn.className = 'diagram-plate-btn';
    zoomBtn.textContent = 'Expand';
    zoomBtn.addEventListener('click', () => {
      const clone = img.cloneNode(true) as HTMLImageElement;
      clone.className = 'diagram-lightbox-img';
      openLightbox(label, clone);
    });
    img.style.cursor = 'zoom-in';
    img.addEventListener('click', () => zoomBtn.click());

    caption.appendChild(capText);
    caption.appendChild(zoomBtn);
    figure.appendChild(caption);
  });

  // 5. Upgrade ASCII / Flow diagrams (both Expressive Code & plain <pre>) into Blueprint Plates
  let diagIndex = 0;
  container.querySelectorAll('.expressive-code').forEach((ec) => {
    if (ec.closest('.diagram-plate')) return;
    const pre = ec.querySelector('pre');
    if (!pre) return;
    const lang = (pre.getAttribute('data-language') || '').toLowerCase();
    const ecLines = Array.from(pre.querySelectorAll('.ec-line .code')).map((el) =>
      (el.textContent || '').replace(/\u00a0/g, ' ')
    );
    const raw = ecLines.length > 0 ? ecLines.join('\n') : (pre.textContent || '').replace(/\u00a0/g, ' ');
    const lineCount = ecLines.length > 0 ? ecLines.length : raw.split('\n').length;
    const isDiagramLang = lang === 'text' || lang === 'txt' || lang === 'ascii' || lang === '';
    if (!isDiagramLang || !BOX_OR_FLOW_REGEX.test(raw) || lineCount < 3) return;

    diagIndex += 1;
    const plate = buildBlueprintPlate(raw.trimEnd(), `DIAGRAM ${String(diagIndex).padStart(2, '0')}`);
    ec.parentNode?.replaceChild(plate, ec);
  });

  // 6. Plain non-Expressive-Code <pre> blocks: Blueprint plate if diagram, else framed code block
  container.querySelectorAll('pre').forEach((pre) => {
    if (pre.closest('.expressive-code') || pre.closest('.code-frame') || pre.closest('.diagram-plate')) return;
    const code = pre.querySelector('code');
    const cls = code?.className || '';
    const langMatch = cls.match(/language-([a-z0-9_+-]+)/i);
    const lang = langMatch ? langMatch[1] : 'text';
    const raw = pre.textContent || '';

    if ((lang === 'text' || lang === 'txt' || lang === 'ascii') && BOX_OR_FLOW_REGEX.test(raw) && raw.split('\n').length >= 3) {
      diagIndex += 1;
      const plate = buildBlueprintPlate(raw.trimEnd(), `DIAGRAM ${String(diagIndex).padStart(2, '0')}`);
      pre.parentNode?.replaceChild(plate, pre);
      return;
    }

    const wrapper = document.createElement('div');
    wrapper.className = 'code-frame';
    const bar = document.createElement('div');
    bar.className = 'code-frame-bar';

    const langEl = document.createElement('span');
    langEl.textContent = lang;

    const copyBtn = document.createElement('button');
    copyBtn.type = 'button';
    copyBtn.textContent = 'Copy';
    copyBtn.className = 'diagram-plate-btn';
    copyBtn.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(raw);
        copyBtn.textContent = 'Copied';
        setTimeout(() => {
          copyBtn.textContent = 'Copy';
        }, 1400);
      } catch {}
    });

    bar.appendChild(langEl);
    bar.appendChild(copyBtn);
    pre.parentNode?.insertBefore(wrapper, pre);
    wrapper.appendChild(bar);
    wrapper.appendChild(pre);
  });
}

export function enhanceTopologyBlocks(root: ParentNode = document) {
  let idx = 0;
  root.querySelectorAll<HTMLPreElement>('[data-topology-diagram]').forEach((pre) => {
    if (pre.closest('.diagram-plate')) return;
    idx += 1;
    const raw = (pre.textContent || '').trimEnd();
    const label = pre.dataset.topologyLabel || `TOPOLOGY ${String(idx).padStart(2, '0')}`;
    const plate = buildBlueprintPlate(raw, label);
    pre.parentNode?.replaceChild(plate, pre);
  });
}
