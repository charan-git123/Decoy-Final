'use strict';

window.DecoyX = window.DecoyX || {};

(() => {
  const $ = (id) => document.getElementById(id);

  // All attacker-controlled data is rendered exclusively via textContent, never innerHTML.
  function createEl(tag, className, text) {
    const node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function createButton(label, onClick, className) {
    const button = createEl('button', className || 'ghost', label);
    button.type = 'button';
    button.addEventListener('click', onClick);
    return button;
  }

  let statusClearTimer = null;

  function announce(message, isError = false) {
    const banner = $('statusToast');
    if (!banner) {
      return;
    }
    banner.textContent = message;
    banner.classList.toggle('is-error', isError);
    if (statusClearTimer) {
      clearTimeout(statusClearTimer);
    }
    statusClearTimer = setTimeout(() => {
      banner.textContent = '';
      banner.classList.remove('is-error');
    }, 6000);
  }

  function openConfirmDialog({ title, body, confirmLabel = 'Confirm', onConfirm }) {
    const dialog = $('modalDialog');
    $('modalTitle').textContent = title;
    $('modalBody').textContent = body;
    const inputEl = $('modalValueInput');
    inputEl.classList.add('is-hidden');
    inputEl.value = '';
    $('modalActions').replaceChildren(
      createButton(
        confirmLabel,
        async () => {
          dialog.close();
          await onConfirm();
        },
        'primary'
      ),
      createButton('Cancel', () => dialog.close(), 'ghost')
    );
    dialog.showModal();
  }

  function openValueDialog(title, value) {
    const dialog = $('modalDialog');
    $('modalTitle').textContent = title;
    $('modalBody').textContent = 'Copy and deploy this canary value in your target environment.';
    const inputEl = $('modalValueInput');
    inputEl.classList.remove('is-hidden');
    inputEl.value = value;

    const copyBtn = createButton(
      'Copy to clipboard',
      async () => {
        try {
          if (navigator.clipboard && navigator.clipboard.writeText) {
            await navigator.clipboard.writeText(value);
            announce('Canary value copied to clipboard.');
          } else {
            inputEl.select();
            announce('Select and copy the highlighted value.');
          }
        } catch (_err) {
          inputEl.select();
          announce('Clipboard blocked; copy the selected text manually.', true);
        }
      },
      'primary'
    );

    $('modalActions').replaceChildren(copyBtn, createButton('Close', () => dialog.close(), 'ghost'));
    dialog.showModal();
    inputEl.select();
  }

  async function api(url, options = {}) {
    const response = await fetch(url, {
      ...options,
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'decoyx',
        ...(options.headers || {}),
      },
    });
    if (response.status === 401) {
      window.location.assign('/login');
      return null;
    }
    const payload = await response.json().catch(() => ({}));
    if (!response.ok && payload.error) {
      announce(payload.error, true);
    }
    return payload;
  }

  const post = (url, body) => api(url, { method: 'POST', body: JSON.stringify(body || {}) });

  function renderTableBody(tbody, rows) {
    tbody.replaceChildren();
    rows.forEach((cells) => {
      const tr = createEl('tr');
      cells.forEach((cell) => {
        const td = createEl('td');
        if (cell instanceof Node) {
          td.append(cell);
        } else {
          td.textContent = String(cell);
        }
        tr.append(td);
      });
      tbody.append(tr);
    });
  }

  function initTabs(onTabChange) {
    const tabButtons = Array.from(document.querySelectorAll('#nav [role="tab"]'));

    function activateTab(tabButton, moveFocus = false) {
      if (!tabButton.dataset.t) {
        return;
      }
      tabButtons.forEach((btn) => {
        const selected = btn === tabButton;
        btn.setAttribute('aria-selected', selected ? 'true' : 'false');
        btn.tabIndex = selected ? 0 : -1;
        const panel = $(btn.getAttribute('aria-controls'));
        if (panel) {
          panel.hidden = !selected;
        }
      });
      if (moveFocus) {
        tabButton.focus();
      }
      onTabChange();
    }

    tabButtons.forEach((btn, idx) => {
      btn.addEventListener('click', () => activateTab(btn, false));
      btn.addEventListener('keydown', (event) => {
        const keyMap = {
          ArrowRight: (idx + 1) % tabButtons.length,
          ArrowLeft: (idx - 1 + tabButtons.length) % tabButtons.length,
          Home: 0,
          End: tabButtons.length - 1,
        };
        if (Object.prototype.hasOwnProperty.call(keyMap, event.key)) {
          event.preventDefault();
          activateTab(tabButtons[keyMap[event.key]], true);
        }
      });
    });
  }

  window.DecoyX.ui = {
    $,
    createEl,
    createButton,
    announce,
    openConfirmDialog,
    openValueDialog,
    api,
    post,
    renderTableBody,
    initTabs,
  };
})();
