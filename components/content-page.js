import Collection from './collection.js';
import { DashboardHeader } from './dashboard.js';
import { contentSources } from '../lib/content-items.js';
import { dashboardList } from '../lib/dashboard-data.js';

export default async function ContentPage({ type, title, description, collectionTitle, searchParams, filterLabel }) {
  const { checkedAt, sources, unavailable, filters, items, ...pagination } = await dashboardList(type, await searchParams);
  const delayed = contentSources({ sources }, type).filter((source) => source.delayed);
  return (
    <>
      <DashboardHeader title={title} description={description} checkedAt={checkedAt}
        unavailable={unavailable} delayed={delayed.length > 0} />
      {delayed.length > 0 && <p className="inline-status" role="status">Update delayed for {delayed.map((source) => source.name).join(', ')}. The last available results are shown.</p>}
      <Collection title={collectionTitle} type={type} items={items} pagination={pagination} filterLabel={filterLabel} filters={filters}
        emptyMessage={unavailable ? 'Results are temporarily unavailable.' : !checkedAt ? 'Results will appear after the first scheduled update.' : type === 'events' ? 'No upcoming events are listed.' : 'No news is available yet.'} />
    </>
  );
}
