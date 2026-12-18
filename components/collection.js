'use client';

import { useState } from 'react';
import { formatCheck, formatDate } from './dashboard.js';
import { releaseColumns, sortReleases } from './release-sort.js';

function ReleaseStatus({ status }) {
  return (
    <span className={`pill ${status === 'Update delayed' ? 'pill-warning' : status === 'Current' ? 'pill-success' : ''}`}>
      {status}
    </span>
  );
}

function ReleaseSourceLink({ item }) {
  const label = ` for ${item.name} ${item.channel}`;
  return (
    <div>
      {item.url && <a className="source-link" href={item.url}>Source<span className="sr-only">{label}</span></a>}
    </div>
  );
}

function ReleaseDetailsLink({ item }) {
  if (!item.detailsHref) return null;
  return (
    <a className="release-details-link" href={item.detailsHref} title="View release details"
      aria-label={`View release details for ${item.name} ${item.channel}`}>
      <span className="release-details-icon" aria-hidden="true" />
    </a>
  );
}

function ReleaseTable({ items, sort, onSort }) {
  return (
    <div className="release-table" tabIndex={0} role="region" aria-labelledby="release-table-caption">
      <table>
        <caption className="sr-only" id="release-table-caption">Monitored software releases</caption>
        <thead>
          <tr>
            {releaseColumns.map(({ key, label }) => (
              <th key={key} scope="col" aria-sort={sort.column === key ? sort.direction : undefined}>
                <button type="button" aria-description="Sortable" onClick={() => onSort(key)}>
                  {label}<span className="release-sort-icon" aria-hidden="true" />
                </button>
              </th>
            ))}
            <th className="release-actions" scope="col">Actions</th>
          </tr>
        </thead>
        <tbody>
          {items.map((item) => (
            <tr key={item.id}>
              <th scope="row"><strong>{item.name}</strong><span className="row-category">{item.category}</span></th>
              <td><span className={`pill ${item.channel === 'LTS' ? 'pill-lts' : ''}`}>{item.channel}</span></td>
              <td><span className="version">{item.version ?? '—'}</span></td>
              <td>{item.releasedAt ? <time dateTime={item.releasedAt}>{formatDate(item.releasedAt)}</time> : '—'}</td>
              <td><ReleaseStatus status={item.status} /></td>
              <td><ReleaseSourceLink item={item} /></td>
              <td className="release-actions"><ReleaseDetailsLink item={item} /></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function ReleaseCards({ items }) {
  return (
    <ul className="release-cards">
      {items.map((item) => (
        <li key={item.id}>
          <div className="flex justify-between gap-3">
            <div><h3>{item.name}</h3><span className="row-category">{item.category}</span></div>
            <ReleaseStatus status={item.status} />
          </div>
          <dl className="release-card-details">
            <div><dt>Channel</dt><dd>{item.channel}</dd></div>
            <div><dt>Latest version</dt><dd className="version">{item.version ?? '—'}</dd></div>
            <div><dt>Released</dt><dd>{item.releasedAt ? <time dateTime={item.releasedAt}>{formatDate(item.releasedAt)}</time> : '—'}</dd></div>
          </dl>
          <div className="flex items-center justify-between gap-3">
            <ReleaseSourceLink item={item} />
            <ReleaseDetailsLink item={item} />
          </div>
        </li>
      ))}
    </ul>
  );
}

function AlertDate({ value }) {
  return <time dateTime={value}>{value.length === 10 ? formatDate(value) : formatCheck(value) + ' WIB'}</time>;
}

function ContentList({ items, events, alerts }) {
  return (
    <ul className="content-list">
      {items.map((item) => (
        <li key={alerts ? item.id : `${item.url}|${events ? item.title : ''}`}>
          {events && (
            <div className="event-date">
              <time dateTime={item.startDate}>{formatDate(item.startDate)}</time>
              {item.endDate !== item.startDate && <span>through <time dateTime={item.endDate}>{formatDate(item.endDate)}</time></span>}
            </div>
          )}
          <div className="content-entry">
            <div className="flex flex-wrap items-center gap-2">
              <span className={'pill ' + (alerts && item.category === 'Upcoming Security Release' ? 'pill-warning' : '')}>{item.category ?? item.region}</span>
              {alerts && item.severity && <span className={'pill capitalize ' + (['critical', 'high'].includes(item.severity) ? 'pill-warning' : '')}>{item.severity}</span>}
              {item.draft && <span className="pill pill-warning">Draft</span>}
              {item.online && <span className="pill pill-lts">Online</span>}
            </div>
            <h3 className="break-words"><a href={item.url}>{item.title}</a></h3>
            {alerts && item.summary && <p className="my-2 break-words text-sm leading-relaxed text-[var(--muted)]">{item.summary}</p>}
            {alerts && item.scheduledAt && (
              <p className="my-2 text-sm font-semibold">Announced schedule <AlertDate value={item.scheduledAt} />
                {item.scheduledEndAt && <> – <AlertDate value={item.scheduledEndAt} /></>}</p>
            )}
            {alerts && item.cves?.length > 0 && <p className="my-2 break-words text-xs text-[var(--muted)]">{item.cves.join(' · ')}</p>}
            <div className="entry-meta">
              <span>{item.source}</span>
              {events
                ? item.location && !item.online && <span>{item.location}</span>
                : alerts ? <>
                  <strong>{item.programNames}</strong>
                  <span>{item.publishedAt ? 'Published ' : 'First seen '}<AlertDate value={item.publishedAt ?? item.firstSeenAt} /></span>
                </> : <><span>{item.region}</span>{item.publishedOn && <time dateTime={item.publishedOn}>{formatDate(item.publishedOn)}</time>}</>}
            </div>
          </div>
        </li>
      ))}
    </ul>
  );
}

export default function Collection({ title, type, items, emptyMessage, filters, filterLabel, programs = [] }) {
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState('');
  const [channel, setChannel] = useState('');
  const [program, setProgram] = useState('');
  const [sort, setSort] = useState({ column: '', direction: 'ascending' });
  const isReleases = type === 'releases';
  const isAlerts = type === 'security-alerts';
  const channels = isReleases ? [...new Set(items.map((item) => item.channel))].sort() : [];
  const sortedColumn = releaseColumns.find(({ key }) => key === sort.column);
  const search = query.trim().toLowerCase();
  const visible = items.filter((item) => {
    const keys = [item.name, item.title, item.source, item.version, item.channel, item.category, item.region, item.location,
      item.summary, item.programNames, item.cves?.join(' ')];
    const filterMatch = !filter || (filter === 'Online' ? item.online : (type === 'events' ? item.region : item.category) === filter);
    const channelMatch = !isReleases || !channel || item.channel === channel;
    const programMatch = !isAlerts || !program || item.programs.includes(program);
    return filterMatch && channelMatch && programMatch && (!search || keys.some((value) => value?.toLowerCase().includes(search)));
  });
  const orderedReleases = isReleases ? sortReleases(visible, sort) : visible;

  function toggleSort(column) {
    setSort((current) => ({
      column,
      direction: current.column === column && current.direction === 'ascending' ? 'descending' : 'ascending',
    }));
  }

  return (
    <section className="collection" aria-labelledby="collection-title">
      <div className="collection-heading">
        <div>
          <h2 id="collection-title">{title}</h2>
          <p role="status">
            {visible.length} {visible.length === 1 ? 'result' : 'results'}
            {isReleases && sortedColumn && <span className="sr-only">. Sorted by {sortedColumn.label}, {sort.direction}.</span>}
          </p>
        </div>
        <div className="collection-controls">
          <label>
            <span>Search</span>
            <input type="search" placeholder={isAlerts ? "Search alerts" : "Search " + type} value={query} onChange={(event) => setQuery(event.target.value)} />
          </label>
          <label>
            <span>{filterLabel}</span>
            <select value={filter} onChange={(event) => setFilter(event.target.value)}>
              <option value="">All {filterLabel === "Category" ? "categories" : "regions"}</option>
              {filters.map((value) => <option key={value}>{value}</option>)}
            </select>
          </label>
          {isAlerts && (
            <label>
              <span>Program</span>
              <select className="max-w-full" value={program} onChange={(event) => setProgram(event.target.value)}>
                <option value="">All programs</option>
                {[...programs].sort((a, b) => a.name.localeCompare(b.name)).map(({ id, name }) => <option key={id} value={id}>{name}</option>)}
              </select>
            </label>
          )}
          {isReleases && (
            <>
              <label>
                <span>Channel</span>
                <select value={channel} onChange={(event) => setChannel(event.target.value)}>
                  <option value="">All channels</option>
                  {channels.map((value) => <option key={value}>{value}</option>)}
                </select>
              </label>
              <label className="release-sort-control">
                <span>Sort by</span>
                <select value={sort.column} onChange={(event) => setSort({ column: event.target.value, direction: 'ascending' })}>
                  <option value="">Catalog order</option>
                  {releaseColumns.map(({ key, label }) => <option key={key} value={key}>{label}</option>)}
                </select>
              </label>
              <label className="release-sort-control">
                <span>Sort order</span>
                <select value={sort.direction} disabled={!sort.column}
                  onChange={(event) => setSort({ column: sort.column, direction: event.target.value })}>
                  <option value="ascending">Ascending</option>
                  <option value="descending">Descending</option>
                </select>
              </label>
            </>
          )}
        </div>
      </div>
      {visible.length === 0 ? (
        <div className="empty-state">{items.length ? 'No results match your filters.' : emptyMessage}</div>
      ) : isReleases ? (
        <><ReleaseTable items={orderedReleases} sort={sort} onSort={toggleSort} /><ReleaseCards items={orderedReleases} /></>
      ) : (
        <ContentList items={visible} events={type === 'events'} alerts={isAlerts} />
      )}
    </section>
  );
}
