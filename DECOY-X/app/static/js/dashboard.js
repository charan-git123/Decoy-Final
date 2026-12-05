'use strict';

(() => {
  const {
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
  } = window.DecoyX.ui;
  const { updateCharts, updateTopChart, prefersReducedMotion } = window.DecoyX.charts;

  let currentRole = 'analyst';
  let activeEventId = null;
  let replayTimer = null;

  function renderKpis(stats) {
    const container = $('kpis');
    container.replaceChildren();
    const cards = [
      ['Events', stats.total, 'info'],
      ['Critical', stats.severity.Critical, 'critical'],
      ['High', stats.severity.High, 'high'],
      ['Canary and honey hits', stats.canary_hits, 'ok'],
    ];
    cards.forEach(([label, value, dotTone]) => {
      const card = createEl('div', 'kpi');
      const dot = createEl('span', `kpi-dot ${dotTone}`);
      dot.setAttribute('aria-hidden', 'true');
      card.append(dot, createEl('b', '', value), createEl('span', '', label));
      container.append(card);
    });
  }

  function renderFeed(events) {
    const tbody = $('feed');
    tbody.replaceChildren();
    $('feedEmpty').classList.toggle('is-hidden', events.length > 0);

    events.forEach((event) => {
      const tr = createEl('tr', 'row');
      tr.tabIndex = 0;
      tr.setAttribute('aria-selected', event.id === activeEventId ? 'true' : 'false');
      tr.setAttribute(
        'aria-label',
        `${event.severity} event score ${event.score} from ${event.source} on ${event.asset}, type ${event.event_type.replace('_', ' ')}`
      );

      [
        event.ts.slice(11, 19),
        event.source,
        event.asset,
        event.event_type.replace('_', ' '),
        event.score,
      ].forEach((value) => tr.append(createEl('td', '', value)));

      const sevCell = createEl('td');
      sevCell.append(createEl('span', `sev ${event.severity}`, event.severity));
      tr.append(sevCell);

      const openHandler = () => openDetail(event.id);
      tr.addEventListener('click', openHandler);
      tr.addEventListener('keydown', (keyEvent) => {
        if (keyEvent.key === 'Enter' || keyEvent.key === ' ') {
          keyEvent.preventDefault();
          openHandler();
        }
      });
      tbody.append(tr);
    });
  }

  function renderRecommendations(items) {
    const container = $('recs');
    container.replaceChildren();
    if (!items.length) {
      container.append(
        createEl('div', 'empty', 'Nothing to review. Sources scoring 65 or higher appear here.')
      );
      return;
    }

    items.forEach((rec) => {
      const card = createEl('div', 'rec');
      card.append(
        createEl('b', '', `${rec.source} (${rec.status})`),
        createEl('div', 'mut', rec.reason),
        createEl('pre', '', `${rec.ufw}\n${rec.iptables}`)
      );

      if (rec.status === 'pending' && currentRole === 'admin') {
        const actions = createEl('div', 'acts');
        actions.append(
          createButton(
            'Approve rule',
            async () => {
              const res = await post(`/api/recommendations/${rec.id}/review`, {
                decision: 'approve',
              });
              if (res && res.status) {
                announce(`Recommendation ${rec.id} approved. Apply the firewall rule manually.`);
              }
              refresh();
            },
            'primary'
          ),
          createButton(
            'Reject',
            async () => {
              const res = await post(`/api/recommendations/${rec.id}/review`, {
                decision: 'reject',
              });
              if (res && res.status) {
                announce(`Recommendation ${rec.id} rejected.`);
              }
              refresh();
            },
            'ghost'
          ),
          createEl('span', 'mut', 'Approving does not change any firewall.')
        );
        card.append(actions);
      }
      container.append(card);
    });
  }

  function renderProfileAndIntel(event) {
    const grid = createEl('div', 'grid2');
    const profileBox = createEl('div', 'profile');
    const intelBox = createEl('div', 'profile');

    const confText = event.profile.confidence
      ? ` (${Math.round(event.profile.confidence * 100)}% confidence)`
      : '';
    profileBox.append(createEl('b', '', `Attacker profile: ${event.profile.label}${confText}`));
    event.profile.evidence.forEach((item) => profileBox.append(createEl('div', 'mut', `• ${item}`)));

    intelBox.append(createEl('b', '', 'Threat intel'));
    if (!event.intel) {
      intelBox.append(createEl('div', 'mut', 'No enrichment (private address or no API keys set).'));
    } else {
      const intel = event.intel;
      const fields = [
        ['Country', intel.country],
        ['ISP / org', intel.isp || intel.org],
        ['ASN', intel.asn],
        ['Reputation (AbuseIPDB)', intel.abuse_score != null ? `${intel.abuse_score}%` : null],
        ['VirusTotal malicious', intel.vt_malicious],
        ['Open ports', (intel.ports || []).join(', ')],
      ];
      fields.forEach(([label, value]) => {
        if (value) {
          intelBox.append(createEl('div', '', `${label}: ${value}`));
        }
      });
      if (intel.demo) {
        intelBox.append(createEl('div', 'mut', 'Sample data for the demo address.'));
      }
    }

    grid.append(profileBox, intelBox);
    return grid;
  }

  async function openDetail(eventId) {
    activeEventId = eventId;
    const event = await api(`/api/events/${eventId}`);
    if (!event) {
      return;
    }
    const sessionEvents = (await api(`/api/sessions/${encodeURIComponent(event.source)}`)) || [];
    const panel = $('detail');
    const heading = createEl('h2', '', 'Incident detail');
    heading.id = 'detail-heading';
    panel.replaceChildren(heading);

    const summaryLine = createEl('div');
    summaryLine.append(
      createEl('span', `sev ${event.severity}`, `${event.severity} ${event.score}`),
      createEl('span', 'mut', `  ${event.asset} from ${event.source} at ${event.ts}`)
    );
    panel.append(summaryLine);

    if (event.canary_id) {
      panel.append(createEl('div', '', `Canary ID: ${event.canary_id}`));
    }

    panel.append(renderProfileAndIntel(event), createEl('h3', '', 'Why this score'));
    event.factors.forEach((factor) => {
      panel.append(createEl('div', '', `+${factor.points}  ${factor.label}`));
    });

    panel.append(
      createEl('h3', '', 'Raw details'),
      createEl('pre', '', JSON.stringify(event.details, null, 2)),
      createEl('h3', '', 'Investigation history')
    );

    event.history.forEach((entry) => {
      const actorText = entry.actor && entry.actor !== 'system' ? `  by ${entry.actor}` : '';
      panel.append(
        createEl('div', 'mut', `${entry.ts.slice(11, 19)}  ${entry.action}  ${entry.note || ''}${actorText}`)
      );
    });

    panel.append(createEl('h3', '', `Session replay (${sessionEvents.length} events from this source)`));
    const replayBox = createEl('div');
    panel.append(replayBox);

    const drawReplay = (count) => {
      replayBox.replaceChildren();
      sessionEvents.slice(0, count).forEach((step, index) => {
        const row = createEl('div', index === count - 1 ? 'step cur' : 'step');
        row.append(
          createEl('b', '', `${step.ts.slice(11, 19)}  ${step.event_type.replace('_', ' ')}  `),
          createEl('span', 'mut', Object.values(step.details).join(' | '))
        );
        replayBox.append(row);
      });
    };

    drawReplay(sessionEvents.length);
    panel.append(
      createButton(
        'Replay session',
        () => {
          if (replayTimer) {
            clearInterval(replayTimer);
          }
          let stepCount = 0;
          replayTimer = setInterval(() => {
            stepCount += 1;
            drawReplay(stepCount);
            if (stepCount >= sessionEvents.length) {
              clearInterval(replayTimer);
              replayTimer = null;
            }
          }, 700);
        },
        'ghost'
      )
    );
    panel.scrollIntoView({
      behavior: prefersReducedMotion.matches ? 'auto' : 'smooth',
      block: 'nearest',
    });
  }

  async function loadTokens() {
    const tokens = await api('/api/tokens');
    if (!tokens) {
      return;
    }
    renderTableBody(
      $('tokrows'),
      tokens.map((tok) => {
        const actions = createEl('div', 'acts');
        const isTextKind = tok.kind === 'web' || tok.kind === 'apikey';
        actions.append(
          createButton(isTextKind ? 'Show value' : 'Download', () => {
            if (isTextKind) {
              openValueDialog(`Canary token: ${tok.label}`, tok.value);
            } else {
              window.location.assign(`/api/tokens/${tok.id}/download`);
            }
          })
        );
        if (currentRole === 'admin') {
          actions.append(
            createButton('Delete', () => {
              openConfirmDialog({
                title: 'Delete canary token',
                body: `Delete canary token "${tok.label}"? Existing triggers will stop alerting.`,
                confirmLabel: 'Delete token',
                onConfirm: async () => {
                  await api(`/api/tokens/${tok.id}`, { method: 'DELETE' });
                  announce(`Deleted token "${tok.label}".`);
                  loadTokens();
                },
              });
            })
          );
        }
        return [
          tok.label,
          tok.kind,
          tok.hits,
          tok.last_hit ? tok.last_hit.slice(0, 19).replace('T', ' ') : 'never',
          actions,
        ];
      })
    );
  }

  async function loadHoneyUsers() {
    const users = await api('/api/honeyusers');
    if (!users) {
      return;
    }
    renderTableBody(
      $('hrows'),
      users.map((item) => [
        item.username,
        item.note || '',
        currentRole === 'admin'
          ? createButton('Remove', async () => {
              await api(`/api/honeyusers/${item.id}`, { method: 'DELETE' });
              announce(`Removed honey user "${item.username}".`);
              loadHoneyUsers();
            })
          : '',
      ])
    );
  }

  async function loadFleet() {
    const [decoys, integrationState] = await Promise.all([
      api('/api/decoys'),
      api('/api/integrations'),
    ]);
    if (!decoys || !integrationState) {
      return;
    }
    const backendNote =
      integrationState.lifecycle_backend === 'noop'
        ? ' (records the rebuild only; set LIFECYCLE_BACKEND=docker to act)'
        : '';
    $('backend').textContent = `Backend: ${integrationState.lifecycle_backend}${backendNote}`;
    renderTableBody(
      $('drows'),
      decoys.map((item) => [
        item.id,
        item.status,
        item.seed,
        item.ip || 'auto',
        item.created_ts.slice(0, 19).replace('T', ' '),
        item.reason || '',
      ])
    );

    const chipBox = $('integ');
    chipBox.replaceChildren();
    Object.entries(integrationState)
      .filter(([key]) => key !== 'lifecycle_backend')
      .forEach(([key, enabled]) => {
        chipBox.append(
          createEl(
            'span',
            enabled ? 'chip yes' : 'chip',
            `${key.replace(/_/g, ' ')}: ${enabled ? 'on' : 'off'}`
          )
        );
      });
  }

  async function refresh() {
    const [events, stats, recs, metrics] = await Promise.all([
      api('/api/events?limit=60'),
      api('/api/stats'),
      api('/api/recommendations'),
      api('/api/metrics'),
    ]);
    if (!events || !stats) {
      return;
    }
    renderKpis(stats);
    renderFeed(events);
    updateTopChart(stats.top_sources || []);
    if (metrics) {
      updateCharts(metrics);
    }
    if (recs) {
      renderRecommendations(recs);
    }
    if (!$('t-tokens').hidden) {
      loadTokens();
    }
    if (!$('t-identity').hidden) {
      loadHoneyUsers();
    }
    if (!$('t-fleet').hidden) {
      loadFleet();
    }
  }

  initTabs(refresh);

  $('tokenForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    const labelInput = $('tl2');
    const label = labelInput.value.trim();
    if (!label) {
      announce('Please enter a label for the canary token.', true);
      labelInput.focus();
      return;
    }
    const created = await post('/api/tokens', { kind: $('tk').value, label });
    if (created && created.id) {
      labelInput.value = '';
      announce(`Created ${created.kind} canary token "${label}".`);
      loadTokens();
    }
  });

  $('honeyForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    const userInput = $('hu');
    const noteInput = $('hn');
    const username = userInput.value.trim();
    if (!username) {
      announce('Please enter a honey username.', true);
      userInput.focus();
      return;
    }
    const res = await post('/api/honeyusers', { username, note: noteInput.value.trim() });
    if (res && res.ok) {
      userInput.value = '';
      noteInput.value = '';
      announce(`Added honey user "${username}".`);
      loadHoneyUsers();
    }
  });

  $('rebuild').addEventListener('click', () => {
    openConfirmDialog({
      title: 'Burn and rebuild decoy',
      body: 'Destroy the current decoy instance and start a clean one with a fresh seed?',
      confirmLabel: 'Burn and rebuild',
      onConfirm: async () => {
        const res = await post('/api/decoys/rebuild');
        if (res && res.id) {
          announce(`Decoy #${res.id} rebuilt via ${res.backend} backend.`);
          loadFleet();
        }
      },
    });
  });

  $('sim').addEventListener('click', async () => {
    const simButton = $('sim');
    const scenario = $('scn').value;
    simButton.disabled = true;
    const res = await post('/api/simulate', { scenario });
    if (res && res.status === 'started') {
      announce(`Started "${scenario}" safe demo scenario (${res.steps} steps).`);
    }
    setTimeout(
      () => {
        simButton.disabled = false;
      },
      scenario === 'bot' ? 6000 : 62000
    );
  });

  $('out').addEventListener('click', async () => {
    await post('/api/logout');
    window.location.assign('/login');
  });

  function setLiveState(connected) {
    $('dot').className = connected ? 'dot on' : 'dot';
    $('live').textContent = connected ? 'live' : 'polling';
  }

  (async () => {
    const me = await api('/api/me');
    if (!me) {
      return;
    }
    currentRole = me.role;
    $('who').textContent = `${me.user} (${me.role})`;
    if (currentRole !== 'admin') {
      document.querySelectorAll('.admin-only').forEach((el) => el.classList.add('is-hidden'));
    }
    if (window.io) {
      const socket = io();
      socket.on('connect', () => setLiveState(true));
      socket.on('disconnect', () => setLiveState(false));
      ['new_event', 'new_recommendation', 'intel'].forEach((evtName) => {
        socket.on(evtName, refresh);
      });
    } else {
      setLiveState(false);
    }
    setInterval(refresh, 4000);
    refresh();
  })();
})();
