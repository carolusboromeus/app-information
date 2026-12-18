'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';

const pages = [
  { label: 'Releases', href: '/releases' },
  { label: 'Security Alerts', href: '/security-alerts' },
  { label: 'News', href: '/news' },
  { label: 'Events', href: '/events' },
];

export default function Navigation() {
  const pathname = usePathname();
  return (
    <header className="site-header">
      <div className="page-shell header-inner">
        <Link href="/releases" className="wordmark">
          <span className="brand-mark" aria-hidden="true"><i /><i /><i /></span>
          Stack Bulletin
        </Link>
        <nav aria-label="Main navigation" className="main-nav">
          {pages.map(({ href, label }) => (
            <Link key={href} href={href} aria-current={pathname === href ? 'page' : undefined}>{label}</Link>
          ))}
        </nav>
      </div>
    </header>
  );
}
