'use client';

import { useState } from 'react';
import { formatDate } from './dashboard.js';

function ReleaseStatus({ status }) {
  return (
    <span className={`pill ${status === 'Update delayed' ? 'pill-warning' : status === 'Current' ? 'pill-success' : ''}`}>
      {status}
    </span>
  );
}

function ReleaseTable({ items }) {
  return (
    <div className="release-table" tabIndex={0} role="region" aria-labelledby="release-table-caption">
      <table>
        <caption className="sr-only" id="release-table-caption">Monitored software releases</caption>
        <thead>
          <tr>{['Technology', 'Channel', 'Latest version', 'Released', 'Status', 'Source'].map((heading) => (
            <th key={heading} scope="col">{heading}</th>
          ))}</tr>
        </thead>
        <tbody>
          {items.map((item) => (
            <tr key={item.id}>
              <th scope="row"><strong>{item.name}</strong><span className="row-category">{item.category}</span></th>
              <td><span className={`pill ${item.channel === 'LTS' ? 'pill-lts' : ''}`}>{item.channel}</span></td>
              <td><span className="version">{item.version ?? '—'}</span></td>
              <td>{item.releasedAt ? <time dateTime={item.releasedAt}>{formatDate(item.releasedAt)}</time> : '—'}</td>
              <td><ReleaseStatus status={item.status} /></td>
              <td>{item.url && <a className="source-link" href={item.url}>Source<span className="sr-only"> for {item.name} {item.channel}</span></a>}</td>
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
          {item.url && <a className="source-link" href={item.url}>Source<span className="sr-only"> for {item.name} {item.channel}</span></a>}
        </li>
      ))}
    </ul>
  );
}

function ContentList({ items, events }) {
  return (
    <ul className="content-list">
      {items.map((item) => (
        <li key={`${item.url}|${events ? item.title : ''}`}>
          {events && (
            <div className="event-date">
              <time dateTime={item.startDate}>{formatDate(item.startDate)}</time>
              {item.endDate !== item.startDate && <span>through <time dateTime={item.endDate}>{formatDate(item.endDate)}</time></span>}
            </div>
          )}
          <div className="content-entry">
            <div className="flex flex-wrap items-center gap-2">
              <span className="pill">{item.category ?? item.region}</span>
              {item.draft && <span className="pill pill-warning">Draft</span>}
              {item.online && <span className="pill pill-lts">Online</span>}
            </div>
            <h3><a href={item.url}>{item.title}</a></h3>
            <div className="entry-meta">
              <span>{item.source}</span>
              {events
                ? item.location && !item.online && <span>{item.location}</span>
                : <><span>{item.region}</span>{item.publishedOn && <time dateTime={item.publishedOn}>{formatDate(item.publishedOn)}</time>}</>}
            </div>
          </div>
        </li>
      ))}
    </ul>
  );
}

export default function Collection({ title, type, items, emptyMessage, filters, filterLabel }) {
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState('');
  const search = query.trim().toLowerCase();
  const visible = items.filter((item) => {
    const keys = [item.name, item.title, item.source, item.version, item.channel, item.category, item.region, item.location];
    const filterMatch = !filter || (filter === 'Online' ? item.online : (type === 'events' ? item.region : item.category) === filter);
    return filterMatch && (!search || keys.some((value) => value?.toLowerCase().includes(search)));
  });

  return (
    <section className="collection" aria-labelledby="collection-title">
      <div className="collection-heading">
        <div>
          <h2 id="collection-title">{title}</h2>
          <p role="status">{visible.length} {visible.length === 1 ? 'result' : 'results'}</p>
        </div>
        <div className="collection-controls">
          <label>
            <span>Search</span>
            <input type="search" placeholder={`Search ${type}`} value={query} onChange={(event) => setQuery(event.target.value)} />
          </label>
          <label>
            <span>{filterLabel}</span>
            <select value={filter} onChange={(event) => setFilter(event.target.value)}>
              <option value="">All {filterLabel === "Category" ? "categories" : "regions"}</option>
              {filters.map((value) => <option key={value}>{value}</option>)}
            </select>
          </label>
        </div>
      </div>
      {visible.length === 0 ? (
        <div className="empty-state">{items.length ? 'No results match your filters.' : emptyMessage}</div>
      ) : type === 'releases' ? (
        <><ReleaseTable items={visible} /><ReleaseCards items={visible} /></>
      ) : (
        <ContentList items={visible} events={type === 'events'} />
      )}
    </section>
  );
}
