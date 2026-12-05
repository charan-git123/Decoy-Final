'use strict';

window.DecoyX = window.DecoyX || {};

(() => {
  const { $ } = window.DecoyX.ui;

  const SEVERITY_COLORS = {
    Critical: '#ff5c77',
    High: '#ff9f43',
    Medium: '#f4d35e',
    Low: '#5db8e8',
  };

  const mutedColor =
    getComputedStyle(document.documentElement).getPropertyValue('--mut').trim() || '#9db0c5';
  const prefersReducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)');

  if (window.Chart) {
    Chart.defaults.color = mutedColor;
    Chart.defaults.borderColor = 'rgba(127, 150, 175, 0.18)';
    Chart.defaults.font.family = '"Segoe UI", system-ui, sans-serif';
  }

  const waveCanvas = $('waveCanvas');
  const waveCtx = waveCanvas.getContext('2d');
  let waveData = [];
  let waveTick = 0;
  let waveAnimId = null;

  function sizeCanvas(canvas) {
    const rect = canvas.getBoundingClientRect();
    const dpr = window.devicePixelRatio || 1;
    canvas.width = Math.max(1, Math.round(rect.width * dpr));
    canvas.height = Math.max(1, Math.round(rect.height * dpr));
    return dpr;
  }

  function traceWavePath(step, height, sign, reduced) {
    waveCtx.beginPath();
    waveData.forEach((point, i) => {
      const x = i * step;
      const amp = (point.score / 100) * (height * 0.42);
      const jitter = reduced ? 0 : Math.sin(waveTick / 3 + i * 1.7) * amp * 0.16;
      const y = height / 2 + sign * (amp + jitter);
      if (i === 0) {
        waveCtx.moveTo(x, y);
      } else {
        waveCtx.lineTo(x, y);
      }
    });
  }

  function drawWave() {
    const dpr = sizeCanvas(waveCanvas);
    const width = waveCanvas.width;
    const height = waveCanvas.height;
    waveCtx.clearRect(0, 0, width, height);

    waveCtx.strokeStyle = 'rgba(127, 150, 175, 0.18)';
    waveCtx.lineWidth = 1;
    for (let i = 1; i < 4; i += 1) {
      const y = (height * i) / 4;
      waveCtx.beginPath();
      waveCtx.moveTo(0, y);
      waveCtx.lineTo(width, y);
      waveCtx.stroke();
    }

    if (!waveData.length) {
      waveCtx.fillStyle = mutedColor;
      waveCtx.font = `${12 * dpr}px monospace`;
      waveCtx.fillText('awaiting signal...', 10 * dpr, height / 2);
      return;
    }

    const reduced = prefersReducedMotion.matches;
    const count = waveData.length;
    const step = width / Math.max(1, count - 1);
    const latest = waveData[count - 1];

    traceWavePath(step, height, -1, reduced);
    waveCtx.strokeStyle = SEVERITY_COLORS[latest.severity] || '#4fd1a1';
    waveCtx.lineWidth = 2 * dpr;
    waveCtx.shadowBlur = 8;
    waveCtx.shadowColor = waveCtx.strokeStyle;
    waveCtx.stroke();
    waveCtx.shadowBlur = 0;

    traceWavePath(step, height, 1, reduced);
    waveCtx.strokeStyle = 'rgba(139, 114, 255, 0.55)';
    waveCtx.lineWidth = 1.3 * dpr;
    waveCtx.stroke();

    const lastX = (count - 1) * step;
    const lastY = height / 2 - (latest.score / 100) * (height * 0.42);
    waveCtx.beginPath();
    waveCtx.arc(lastX, lastY, 3 * dpr, 0, Math.PI * 2);
    waveCtx.fillStyle = '#ffffff';
    waveCtx.fill();
  }

  function scheduleWaveAnimation() {
    if (waveAnimId) {
      cancelAnimationFrame(waveAnimId);
      waveAnimId = null;
    }
    if (prefersReducedMotion.matches) {
      drawWave();
      return;
    }
    const tick = () => {
      waveTick += 1;
      drawWave();
      waveAnimId = requestAnimationFrame(tick);
    };
    waveAnimId = requestAnimationFrame(tick);
  }

  scheduleWaveAnimation();
  prefersReducedMotion.addEventListener('change', scheduleWaveAnimation);
  window.addEventListener('resize', drawWave);

  const timelineChart = new Chart($('tlChart'), {
    type: 'line',
    data: {
      labels: [],
      datasets: [
        {
          label: 'events',
          data: [],
          borderColor: '#5db8e8',
          backgroundColor: 'rgba(93, 184, 232, 0.15)',
          tension: 0.35,
          fill: true,
          pointRadius: 0,
        },
        {
          label: 'avg score',
          data: [],
          borderColor: '#ff9f43',
          backgroundColor: 'rgba(255, 159, 67, 0.1)',
          tension: 0.35,
          fill: false,
          pointRadius: 0,
          yAxisID: 'y1',
        },
      ],
    },
    options: {
      animation: false,
      maintainAspectRatio: false,
      interaction: { mode: 'index', intersect: false },
      scales: {
        y: { beginAtZero: true, ticks: { precision: 0 } },
        y1: { position: 'right', beginAtZero: true, max: 100, grid: { drawOnChartArea: false } },
        x: { grid: { display: false } },
      },
      plugins: { legend: { display: true, labels: { boxWidth: 10 } } },
    },
  });

  const severityChart = new Chart($('sevChart'), {
    type: 'doughnut',
    data: {
      labels: ['Critical', 'High', 'Medium', 'Low'],
      datasets: [
        {
          data: [0, 0, 0, 0],
          backgroundColor: [
            SEVERITY_COLORS.Critical,
            SEVERITY_COLORS.High,
            SEVERITY_COLORS.Medium,
            SEVERITY_COLORS.Low,
          ],
          borderWidth: 0,
        },
      ],
    },
    options: {
      animation: false,
      maintainAspectRatio: false,
      plugins: { legend: { position: 'bottom', labels: { boxWidth: 10, padding: 8 } } },
      cutout: '62%',
    },
  });

  const profileChart = new Chart($('profChart'), {
    type: 'bar',
    data: {
      labels: ['Bot', 'Script Kiddie', 'Operator', 'Other'],
      datasets: [
        {
          data: [0, 0, 0, 0],
          backgroundColor: ['#5db8e8', '#f4d35e', '#ff5c77', '#9db0c5'],
          borderRadius: 4,
        },
      ],
    },
    options: {
      animation: false,
      maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: { y: { beginAtZero: true, ticks: { precision: 0 } }, x: { grid: { display: false } } },
    },
  });

  const topSourcesChart = new Chart($('topChart'), {
    type: 'bar',
    data: {
      labels: [],
      datasets: [{ data: [], backgroundColor: '#8b72ff', borderRadius: 4 }],
    },
    options: {
      animation: false,
      indexAxis: 'y',
      maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: { x: { beginAtZero: true, ticks: { precision: 0 } } },
    },
  });

  function updateCharts(metrics) {
    waveData = metrics.wave || [];
    $('waveTag').textContent = waveData.length ? `live • ${waveData.length} pts` : 'idle';
    if (waveData.length) {
      const latest = waveData[waveData.length - 1];
      waveCanvas.setAttribute(
        'aria-label',
        `Attack wavelength chart showing ${waveData.length} events. Latest score ${latest.score} (${latest.severity}).`
      );
    } else {
      waveCanvas.setAttribute('aria-label', 'Attack wavelength chart: awaiting signal.');
    }
    if (prefersReducedMotion.matches) {
      drawWave();
    }

    const ts = metrics.timeseries || [];
    timelineChart.data.labels = ts.map((item) => item.minute);
    timelineChart.data.datasets[0].data = ts.map((item) => item.events);
    timelineChart.data.datasets[1].data = ts.map((item) => item.avg_score);
    timelineChart.update('none');
    $('tlChart').setAttribute(
      'aria-label',
      ts.length
        ? `Events per minute across ${ts.length} time buckets. Latest minute: ${ts[ts.length - 1].events} events.`
        : 'Events per minute chart: no data yet.'
    );

    const funnel = metrics.funnel || { Critical: 0, High: 0, Medium: 0, Low: 0 };
    severityChart.data.datasets[0].data = [funnel.Critical, funnel.High, funnel.Medium, funnel.Low];
    severityChart.update('none');
    $('sevChart').setAttribute(
      'aria-label',
      `Severity mix by distinct source: ${funnel.Critical} Critical, ${funnel.High} High, ${funnel.Medium} Medium, ${funnel.Low} Low.`
    );

    const profiles = metrics.profiles || {};
    const bots = profiles['Automated Bot'] || 0;
    const kiddies = profiles['Script Kiddie'] || 0;
    const operators = profiles['Targeted Human Operator'] || 0;
    const other = (profiles.Unclassified || 0) + (profiles['Insufficient data'] || 0);
    profileChart.data.datasets[0].data = [bots, kiddies, operators, other];
    profileChart.update('none');
    $('profChart').setAttribute(
      'aria-label',
      `Attacker profile mix: ${bots} Automated Bot, ${kiddies} Script Kiddie, ${operators} Human Operator, ${other} Other.`
    );
  }

  function updateTopChart(topSources) {
    topSourcesChart.data.labels = topSources.map((item) => item.source);
    topSourcesChart.data.datasets[0].data = topSources.map((item) => item.n);
    topSourcesChart.update('none');
    const summary = topSources.length
      ? topSources.map((item) => `${item.source} (${item.n})`).join(', ')
      : 'no sources recorded yet';
    $('topChart').setAttribute('aria-label', `Top attacker sources: ${summary}.`);
  }

  window.DecoyX.charts = { updateCharts, updateTopChart, prefersReducedMotion };
})();
