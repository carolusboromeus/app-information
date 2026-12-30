import ContentPage from '../../components/content-page.js';

export const metadata = { title: 'Events' };
export const dynamic = 'force-dynamic';

export default function EventsPage({ searchParams }) {
  return (
    <ContentPage type="events" title="Cybersecurity events" description="Upcoming conferences, workshops, and online events from official organizers."
      collectionTitle="Upcoming events" filterLabel="Region" searchParams={searchParams} />
  );
}
