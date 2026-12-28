document.addEventListener("DOMContentLoaded", () => {
  if (typeof Chart === "undefined") return;
  const colors = {
    cyan: "#45d6df",
    green: "#39d6a0",
    amber: "#ffbd5b",
    orange: "#ff845f",
    red: "#ff6f7e",
    grid: "rgba(132, 152, 170, .12)",
    text: "#8397a8",
  };
  const activityCanvas = document.getElementById("activityChart");
  if (activityCanvas) {
    const points = JSON.parse(activityCanvas.dataset.chart);
    new Chart(activityCanvas, {
      type: "line",
      data: {
        labels: points.map((point) => point.day.slice(5)),
        datasets: [{
          data: points.map((point) => point.count),
          borderColor: colors.cyan,
          backgroundColor: "rgba(69,214,223,.12)",
          fill: true,
          tension: 0.35,
          pointRadius: 3,
          pointBackgroundColor: colors.cyan,
        }],
      },
      options: {
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { grid: { display: false }, ticks: { color: colors.text, maxTicksLimit: 7, font: { size: 9 } } },
          y: { beginAtZero: true, ticks: { precision: 0, color: colors.text, font: { size: 9 } }, grid: { color: colors.grid } },
        },
      },
    });
  }
  const riskCanvas = document.getElementById("riskChart");
  if (riskCanvas) {
    const values = JSON.parse(riskCanvas.dataset.chart);
    const labels = ["Low", "Medium", "High", "Critical"];
    new Chart(riskCanvas, {
      type: "doughnut",
      data: {
        labels,
        datasets: [{
          data: labels.map((label) => values[label] || 0),
          backgroundColor: [colors.green, colors.amber, colors.orange, colors.red],
          borderWidth: 0,
          hoverOffset: 4,
        }],
      },
      options: {
        cutout: "72%",
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
      },
    });
  }
});
