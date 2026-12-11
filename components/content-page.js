import Collection from './collection.js';
import { DashboardHeader } from './dashboard.js';
import { contentItems } from '../lib/content-items.js';
import { contentFile, viewSnapshot } from '../lib/storage.js';
import { emptyContent } from '../lib/sync.js';

export default async function ContentPage({ type, title, description, collectionTitle, filters, filterLabel }) {
  const { value, unavailable } = await viewSnapshot(contentFile, emptyContent);
  const delayed = Object.values(value.sources).filter((source) => source.type === type && source.delayed);
  const items = contentItems(value, type);
  return (
    <>
      <DashboardHeader title={title} description={description} checkedAt={value.checkedAt}
        unavailable={unavailable} delayed={delayed.length > 0} />
      {delayed.length > 0 && <p className="inline-status" role="status">Update delayed for {delayed.map((source) => source.name).join(', ')}. The last available results are shown.</p>}
      <Collection title={collectionTitle} type={type} items={items} filterLabel={filterLabel} filters={filters}
        emptyMessage={unavailable ? 'Results are temporarily unavailable.' : !value.checkedAt ? 'Results will appear after the first scheduled update.' : type === 'events' ? 'No upcoming events are listed.' : 'No news is available yet.'} />
    </>
  );
}
