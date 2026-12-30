'use client';

import { useEffect, useLayoutEffect, useRef, useState, useTransition } from 'react';
import { useRouter } from 'next/navigation';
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

function ProgramFilter({ programs, selected, onChange }) {
  const [search, setSearch] = useState('');
  const [open, setOpen] = useState(false);
  const filter = useRef(null);
  const toggle = useRef(null);
  const panel = useRef(null);

  useLayoutEffect(() => {
    if (!open) return;
    const dropdown = panel.current;
    const viewport = window.visualViewport;
    function position() {
      const rect = toggle.current.getBoundingClientRect();
      const left = viewport?.offsetLeft ?? 0;
      const top = viewport?.offsetTop ?? 0;
      const width = viewport?.width ?? window.innerWidth;
      const height = viewport?.height ?? window.innerHeight;
      const below = top + height - rect.bottom - 14;
      const above = rect.top - top - 14;
      const upward = below < 340 && above > below;
      dropdown.style.maxWidth = Math.max(0, width - 20) + 'px';
      dropdown.style.maxHeight = Math.max(0, upward ? above : below) + 'px';
      dropdown.style.left = Math.max(left + 10, Math.min(rect.right, left + width - 10) - dropdown.offsetWidth) - rect.left + 'px';
      dropdown.classList.toggle('opens-up', upward);
    }
    position();
    dropdown.querySelector('input[type="search"]').focus({ preventScroll: true });
    window.addEventListener('resize', position);
    window.addEventListener('scroll', position, true);
    viewport?.addEventListener('resize', position);
    viewport?.addEventListener('scroll', position);
    return () => {
      window.removeEventListener('resize', position);
      window.removeEventListener('scroll', position, true);
      viewport?.removeEventListener('resize', position);
      viewport?.removeEventListener('scroll', position);
    };
  }, [open]);

  useEffect(() => {
    if (!open) return;
    function closeOutside(event) {
      if (!filter.current.contains(event.target)) setOpen(false);
    }
    document.addEventListener('pointerdown', closeOutside);
    document.addEventListener('focusin', closeOutside);
    return () => {
      document.removeEventListener('pointerdown', closeOutside);
      document.removeEventListener('focusin', closeOutside);
    };
  }, [open]);

  const choices = [...programs].sort((a, b) => a.name.localeCompare(b.name))
    .filter(({ name }) => name.toLowerCase().includes(search.trim().toLowerCase()));
  const selectedName = selected.length === 1 ? programs.find(({ id }) => id === selected[0])?.name : null;

  return (
    <div className="program-filter" ref={filter} onKeyDown={(event) => {
      if (open && event.key === 'Escape') {
        event.preventDefault();
        setOpen(false);
        toggle.current.focus();
      }
    }}>
      <span id="program-filter-label">Program</span>
      <div className="program-filter-anchor">
        <button type="button" ref={toggle} className="program-filter-toggle" onClick={() => setOpen(!open)}
          aria-expanded={open} aria-controls={open ? 'program-filter-panel' : undefined}
          aria-labelledby="program-filter-label program-filter-value">
          <span id="program-filter-value">{selectedName ?? (selected.length ? selected.length + ' selected' : 'All programs')}</span>
        </button>
        {open && (
          <div id="program-filter-panel" ref={panel} className="program-filter-panel">
            <label>
              <span className="sr-only">Search programs</span>
              <input type="search" placeholder="Search programs" value={search} onChange={(event) => setSearch(event.target.value)} />
            </label>
            <div className="program-filter-options" role="group" aria-label="Programs">
              {choices.map(({ id, name }) => (
                <label key={id} className="program-filter-choice">
                  <input type="checkbox" checked={selected.includes(id)}
                    onChange={(event) => onChange(event.target.checked ? [...selected, id] : selected.filter((value) => value !== id))} />
                  <span>{name}</span>
                </label>
              ))}
              {!choices.length && <p className="text-sm text-[var(--muted)]">No matching programs.</p>}
            </div>
            {selected.length > 0 && <button type="button" className="source-link" onClick={() => onChange([])}>Clear selection</button>}
          </div>
        )}
      </div>
    </div>
  );
}

function Pagination({ count, page, size, onChange }) {
  const totalPages = Math.ceil(count / size);
  const numbers = [...new Set([1, page - 1, page, page + 1, totalPages])]
    .filter((number) => number >= 1 && number <= totalPages).sort((a, b) => a - b);
  return (
    <nav className="content-pagination" aria-label="Pagination">
      <p role="status">Showing {(page - 1) * size + 1}–{Math.min(page * size, count)} of {count} results</p>
      {totalPages > 1 && <div className="pagination-controls">
        <button type="button" disabled={page === 1} onClick={() => onChange(page - 1)}>Previous</button>
        {numbers.map((number, index) => (
          <span key={number} className="pagination-number">
            {index > 0 && number - numbers[index - 1] > 1 && <span className="pagination-ellipsis" aria-hidden="true">…</span>}
            <button type="button" aria-label={'Page ' + number} aria-current={number === page ? 'page' : undefined}
              onClick={() => onChange(number)}>{number}</button>
          </span>
        ))}
        <button type="button" disabled={page === totalPages} onClick={() => onChange(page + 1)}>Next</button>
      </div>}
    </nav>
  );
}

export default function Collection({ title, type, items, emptyMessage, filters, filterLabel, programs = [], pagination }) {
  const router = useRouter();
  const [pending, startTransition] = useTransition();
  const timer = useRef(null);
  const [options, setOptions] = useState(pagination?.options ?? { query: '', filter: '', selectedPrograms: [] });
  const { query, filter, selectedPrograms } = options;
  const [channel, setChannel] = useState('');
  const [sort, setSort] = useState({ column: '', direction: 'ascending' });
  const isReleases = type === 'releases';
  const isAlerts = type === 'security-alerts';
  const channels = isReleases ? [...new Set(items.map((item) => item.channel))].sort() : [];
  const sortedColumn = releaseColumns.find(({ key }) => key === sort.column);
  const search = query.trim().toLowerCase();
  const visible = !isReleases ? items : items.filter((item) => {
    const keys = [item.name, item.version, item.channel, item.category];
    return (!filter || item.category === filter) && (!channel || item.channel === channel)
      && (!search || keys.some((value) => value?.toLowerCase().includes(search)));
  });
  const orderedReleases = isReleases ? sortReleases(visible, sort) : visible;
  const count = pagination?.count ?? visible.length;

  useEffect(() => () => clearTimeout(timer.current), []);
  useEffect(() => {
    // Restore filters on history navigation without overwriting a search being typed.
    if (pagination && !pending && !timer.current) setOptions(pagination.options);
  }, [pagination, pending]);

  function change(patch, page = 1) {
    const next = { ...options, ...patch, page };
    setOptions(next);
    if (isReleases) return;
    clearTimeout(timer.current);
    const navigate = () => {
      timer.current = null;
      const params = new URLSearchParams();
      if (next.query) params.set('q', next.query);
      if (next.filter) params.set('filter', next.filter);
      for (const id of next.selectedPrograms) params.append('program', id);
      if (page > 1) params.set('page', String(page));
      const href = '/' + type + (params.size ? '?' + params : '');
      startTransition(() => {
        if (patch) router.replace(href, { scroll: false });
        else router.push(href, { scroll: false });
      });
    };
    if (patch?.query) timer.current = setTimeout(navigate, 300);
    else navigate();
  }

  function changePage(next) {
    change(null, next);
    document.getElementById('collection-title')?.scrollIntoView?.({ block: 'start' });
  }

  function toggleSort(column) {
    setSort((current) => ({
      column,
      direction: current.column === column && current.direction === 'ascending' ? 'descending' : 'ascending',
    }));
  }

  return (
    <section className={isAlerts ? "collection alerts-collection" : "collection"} aria-labelledby="collection-title" aria-busy={pending}>
      <div className="collection-heading">
        <div>
          <h2 id="collection-title">{title}</h2>
          <p role="status">
            {count} {count === 1 ? 'result' : 'results'}
            {isReleases && sortedColumn && <span className="sr-only">. Sorted by {sortedColumn.label}, {sort.direction}.</span>}
          </p>
        </div>
        <div className="collection-controls">
          <label>
            <span>Search</span>
            <input type="search" placeholder={isAlerts ? "Search alerts" : "Search " + type} value={query} maxLength={200}
              onChange={(event) => change({ query: event.target.value })} />
          </label>
          <label>
            <span>{filterLabel}</span>
            <select value={filter} onChange={(event) => change({ filter: event.target.value })}>
              <option value="">All {filterLabel === "Category" ? "categories" : "regions"}</option>
              {filters.map((value) => <option key={value}>{value}</option>)}
            </select>
          </label>
          {isAlerts && <ProgramFilter programs={programs} selected={selectedPrograms}
            onChange={(selectedPrograms) => change({ selectedPrograms })} />}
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
        <div className="empty-state">{items.length || (pagination?.available && (search || filter || selectedPrograms.length)) ? 'No results match your filters.' : emptyMessage}</div>
      ) : isReleases ? (
        <><ReleaseTable items={orderedReleases} sort={sort} onSort={toggleSort} /><ReleaseCards items={orderedReleases} /></>
      ) : (
        <>
          <ContentList items={items} events={type === 'events'} alerts={isAlerts} />
          <Pagination count={count} page={pagination.options.page} size={pagination.pageSize} onChange={changePage} />
        </>
      )}
    </section>
  );
}
