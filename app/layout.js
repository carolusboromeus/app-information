import { Analytics } from '@vercel/analytics/next';
import Navigation from '../components/navigation.js';
import './globals.css';

export const metadata = {
  title: { default: 'Stack Bulletin', template: '%s | Stack Bulletin' },
  description: 'Track software releases, cybersecurity news and upcoming events.',
};

export default function RootLayout({ children }) {
  return (
    <html lang="en">
      <body>
        <a className="skip-link" href="#main-content">Skip to content</a>
        <Navigation />
        <main id="main-content" className="page-shell">
          {children}
        </main>
        <footer className="site-footer">
          <div className="page-shell flex flex-wrap items-center justify-between gap-3">
            <span>Stack Bulletin</span>
            <span>Check times in Jakarta time (WIB)</span>
          </div>
        </footer>
        <Analytics />
      </body>
    </html>
  );
}
