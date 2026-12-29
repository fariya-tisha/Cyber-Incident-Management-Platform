
window.CimpCharts = (function () {
  const INK = '#f1eefb';
  const GRID = 'rgba(255, 255, 255, 0.06)';

  // '#a78bfa' + 0.4 -> 'rgba(167, 139, 250, 0.4)'
  function rgba(hex, alpha) {
    const h = String(hex).replace('#', '');
    const n = parseInt(h.length === 3 ? h.replace(/(.)/g, '$1$1') : h, 16);
    return 'rgba(' + ((n >> 16) & 255) + ', ' + ((n >> 8) & 255) + ', ' + (n & 255) + ', ' + alpha + ')';
  }

  if (typeof Chart !== 'undefined') {
    try {
      const tip = Chart.defaults.plugins.tooltip;
      tip.backgroundColor = '#0e0a21';
      tip.borderColor = 'rgba(167, 139, 250, 0.45)';
      tip.borderWidth = 1;
      tip.padding = 10;
      tip.cornerRadius = 10;
      tip.titleColor = '#a78bfa';
      tip.bodyColor = INK;
      tip.displayColors = false;
      Chart.defaults.plugins.legend.labels.usePointStyle = true;
    } catch (err) {  }
  }

  function barGradient(colors, horizontal) {
    return function (context) {
      const chart = context.chart;
      const area = chart.chartArea;
      const color = Array.isArray(colors) ? colors[context.dataIndex % colors.length] : colors;
      if (!area) return color; 
      const g = horizontal
        ? chart.ctx.createLinearGradient(area.left, 0, area.right, 0)
        : chart.ctx.createLinearGradient(0, area.top, 0, area.bottom);
      g.addColorStop(0, rgba(color, horizontal ? 0.15 : 0.95));
      g.addColorStop(1, rgba(color, horizontal ? 0.95 : 0.1));
      return g;
    };
  }

  function areaGradient(color) {
    return function (context) {
      const chart = context.chart;
      const area = chart.chartArea;
      if (!area) return rgba(color, 0.2);
      const g = chart.ctx.createLinearGradient(0, area.top, 0, area.bottom);
      g.addColorStop(0, rgba(color, 0.5));
      g.addColorStop(1, rgba(color, 0));
      return g;
    };
  }

  
  function lineDataset(color) {
    return {
      borderColor: color,
      backgroundColor: areaGradient(color),
      borderWidth: 2.5,
      fill: true,
      tension: 0.4,
      pointRadius: 0,
      pointHoverRadius: 6,
      pointHoverBackgroundColor: '#ffffff',
      pointHoverBorderColor: color,
      pointHoverBorderWidth: 3,
    };
  }

  function barOptions(horizontal) {
    const valueAxis = { beginAtZero: true, ticks: { precision: 0 }, grid: { color: GRID }, border: { display: false } };
    const nameAxis = { grid: { display: false }, border: { display: false } };
    return {
      responsive: true,
      maintainAspectRatio: false,
      indexAxis: horizontal ? 'y' : 'x',
      layout: { padding: horizontal ? { right: 26 } : { top: 20 } },
      plugins: { legend: { display: false } },
      scales: horizontal ? { x: valueAxis, y: nameAxis } : { x: nameAxis, y: valueAxis },
    };
  }

  function lineOptions() {
    return {
      responsive: true,
      maintainAspectRatio: false,
      interaction: { mode: 'index', intersect: false },
      plugins: { legend: { display: false } },
      scales: {
        x: { grid: { display: false }, border: { display: false } },
        y: { beginAtZero: true, ticks: { precision: 0 }, grid: { color: GRID }, border: { display: false } },
      },
    };
  }


  const valueLabels = {
    id: 'valueLabels',
    afterDatasetsDraw(chart) {
      const ctx = chart.ctx;
      const horizontal = chart.options.indexAxis === 'y';
      const data = chart.data.datasets[0].data;
      ctx.save();
      ctx.fillStyle = INK;
      ctx.font = '600 12px "Inter", "Segoe UI", system-ui, sans-serif';
      chart.getDatasetMeta(0).data.forEach((bar, i) => {
        if (!data[i]) return; // no label for 0
        if (horizontal) {
          ctx.textAlign = 'left';
          ctx.textBaseline = 'middle';
          ctx.fillText(data[i], bar.x + 6, bar.y);
        } else {
          ctx.textAlign = 'center';
          ctx.textBaseline = 'bottom';
          ctx.fillText(data[i], bar.x, bar.y - 6);
        }
      });
      ctx.restore();
    },
  };

  const glowLine = {
    id: 'glowLine',
    beforeDatasetDraw(chart, args) {
      const ds = chart.data.datasets[args.index];
      chart.ctx.save();
      chart.ctx.shadowColor = typeof ds.borderColor === 'string' ? ds.borderColor : '#a78bfa';
      chart.ctx.shadowBlur = 16;
    },
    afterDatasetDraw(chart) {
      chart.ctx.restore();
    },
  };

  const hoverLine = {
    id: 'hoverLine',
    afterDatasetsDraw(chart) {
      const active = chart.tooltip ? chart.tooltip.getActiveElements() : [];
      if (!active || active.length === 0) return;
      const x = active[0].element.x;
      const area = chart.chartArea;
      const ctx = chart.ctx;
      ctx.save();
      ctx.setLineDash([4, 4]);
      ctx.strokeStyle = 'rgba(167, 139, 250, 0.5)';
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(x, area.top);
      ctx.lineTo(x, area.bottom);
      ctx.stroke();
      ctx.restore();
    },
  };

  const gaugeCenter = {
    id: 'gaugeCenter',
    afterDraw(chart) {
      const meta = chart.getDatasetMeta(0);
      if (!meta || !meta.data.length) return;
      const arc = meta.data[0];
      const total = chart.data.datasets[0].data.reduce((a, b) => a + Number(b || 0), 0);
      const label = (chart.options.plugins.gaugeCenter && chart.options.plugins.gaugeCenter.label) || '';
      const ctx = chart.ctx;
      ctx.save();
      ctx.textAlign = 'center';
      ctx.textBaseline = 'alphabetic';
      ctx.fillStyle = INK;
      ctx.font = '700 30px "Inter", "Segoe UI", system-ui, sans-serif';
      ctx.fillText(total, arc.x, arc.y - 26);
      ctx.fillStyle = '#8f8aa9';
      ctx.font = '500 12px "Inter", "Segoe UI", system-ui, sans-serif';
      ctx.fillText(label, arc.x, arc.y - 6);
      ctx.restore();
    },
  };

  return { rgba, barGradient, areaGradient, lineDataset, barOptions, lineOptions, valueLabels, glowLine, hoverLine, gaugeCenter };
})();
