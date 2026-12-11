const checkFormat = new Intl.DateTimeFormat('en-GB', {
  dateStyle: 'medium', timeStyle: 'short', timeZone: 'Asia/Jakarta',
});
const dateFormat = new Intl.DateTimeFormat('en-GB', {
  dateStyle: 'medium', timeZone: 'UTC',
});

export function formatCheck(value) {
  return value ? checkFormat.format(new Date(value)) : 'Awaiting first check';
}

export function formatDate(value) {
  return value ? dateFormat.format(new Date(value)) : 'Date unavailable';
}

export function DashboardHeader({ title, description, checkedAt, unavailable, delayed }) {
  const timeLabel = unavailable ? 'Update status unavailable' : formatCheck(checkedAt);
  return (
    <section className="dashboard-hero" aria-labelledby="page-title">
      <div className="hero-grid" aria-hidden="true" />
      <div className="hero-content">
        <h1 id="page-title">{title}</h1>
        <p>{description}</p>
      </div>
      <div className="hero-meta">
        <span className="hero-time-label">Last checked</span>
        <span className="hero-time">
          <i aria-hidden="true" className={unavailable || delayed ? 'status-dot delayed' : checkedAt ? 'status-dot' : 'status-dot waiting'} />
          {checkedAt && !unavailable ? <time dateTime={checkedAt}>{timeLabel} WIB</time> : timeLabel}
        </span>
      </div>
    </section>
  );
}

export function Metrics({ items }) {
  return (
    <dl className="metrics-grid">
      {items.map(({ label, value, detail }) => (
        <div key={label} className="metric">
          <dt>{label}</dt>
          <dd><strong className="metric-value">{value}</strong><span className="metric-detail">{detail}</span></dd>
        </div>
      ))}
    </dl>
  );
}
