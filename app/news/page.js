import ContentPage from '../../components/content-page.js';

export const metadata = { title: 'News' };
export const dynamic = 'force-dynamic';

export default function NewsPage({ searchParams }) {
  return (
    <ContentPage type="news" title="Cybersecurity news" description="Agency news, policy updates, and draft standards from Indonesia and around the world."
      collectionTitle="Latest news" filterLabel="Category" searchParams={searchParams} />
  );
}
