import { releases } from './catalog.js';

export const securityPrograms = [...new Set(releases.map(({ name }) => name))]
  .map((name) => ({ id: releases.find((item) => item.name === name).id, name }));

export const securityCategories = ['Upcoming Security Release', 'Security Release', 'Security Advisory'];
export const alertHistoryDays = 90;

const repositories = {
  php: 'php/php-src',
  node: 'nodejs/node',
  go: 'golang/go',
  rust: 'rust-lang/rust',
  react: 'facebook/react',
  laravel: 'laravel/framework',
  requests: 'psf/requests',
  postgresql: 'postgres/postgres',
  mariadb: 'MariaDB/server',
  mongodb: 'mongodb/mongo',
  redis: 'redis/redis',
  python: 'python/cpython',
  java: 'adoptium/temurin-build',
  kotlin: 'JetBrains/kotlin',
  'dotnet-sdk': 'dotnet/sdk',
  ruby: 'ruby/ruby',
  swift: 'swiftlang/swift',
  dart: 'dart-lang/sdk',
  typescript: 'microsoft/TypeScript',
  flutter: 'flutter/flutter',
  gradle: 'gradle/gradle',
  maven: 'apache/maven',
  'spring-boot': 'spring-projects/spring-boot',
  django: 'django/django',
  npm: 'npm/cli',
  pnpm: 'pnpm/pnpm',
  composer: 'composer/composer',
  yarn: 'yarnpkg/berry',
  pip: 'pypa/pip',
  uv: 'astral-sh/uv',
  poetry: 'python-poetry/poetry',
  bundler: 'rubygems/rubygems',
  rubygems: 'rubygems/rubygems',
  nginx: 'nginx/nginx',
  'apache-httpd': 'apache/httpd',
  pm2: 'Unitech/pm2',
  supervisor: 'Supervisor/supervisor',
  'docker-engine': 'moby/moby',
  kubernetes: 'kubernetes/kubernetes',
};

const publisherSources = [
  { id: 'php-news', programs: ['php'], name: 'PHP News', url: 'https://www.php.net/feed.atom', type: 'php', priority: true },
  { id: 'node-news', programs: ['node'], name: 'Node.js Blog', url: 'https://nodejs.org/en/blog/vulnerability', type: 'node', priority: true },
  { id: 'go-announce', programs: ['go'], name: 'golang-announce', url: 'https://groups.google.com/g/golang-announce', type: 'group', priority: true },
  { id: 'go-security-history', programs: ['go'], name: 'Go Release History', url: 'https://go.dev/doc/devel/release', type: 'go' },
  { id: 'django-announce', programs: ['django'], name: 'django-announce', url: 'https://groups.google.com/g/django-announce', type: 'group', priority: true },
  { id: 'django-news', programs: ['django'], name: 'Django Weblog', url: 'https://www.djangoproject.com/rss/weblog/', type: 'feed', priority: true },
  { id: 'ubuntu-notices', programs: ['ubuntu'], name: 'Ubuntu Security Notices', url: 'https://ubuntu.com/security/notices/atom.xml', type: 'ubuntu', advisory: true, priority: true },
  { id: 'postgresql-news', programs: ['postgresql'], name: 'PostgreSQL Security News', url: 'https://www.postgresql.org/about/newsarchive/security/', type: 'postgresql', priority: true },
  { id: 'mysql-alerts', programs: ['mysql'], name: 'Oracle Security Alerts', url: 'https://www.oracle.com/security-alerts/', type: 'oracle', priority: true },
  { id: 'mysql-community', programs: ['mysql'], name: 'MySQL Community Security Advisories', url: 'https://dev.mysql.com/community/security/advisories/', type: 'mysql' },
  { id: 'sqlite-news', programs: ['sqlite'], name: 'SQLite Release History', url: 'https://www.sqlite.org/changes.html', type: 'sqlite' },
  { id: 'mongodb-alerts', programs: ['mongodb'], name: 'MongoDB Security Alerts', url: 'https://www.mongodb.com/alerts/rss', type: 'feed', advisory: true, include: /MongoDB\s+(?:Community\s+)?Server/i },
  { id: 'python-news', programs: ['python'], name: 'Python Insider', url: 'https://blog.python.org/', type: 'python' },
  { id: 'ruby-news', programs: ['ruby'], name: 'Ruby News', url: 'https://www.ruby-lang.org/en/feeds/news.rss', type: 'feed' },
  { id: 'rust-news', programs: ['rust'], name: 'Rust Blog', url: 'https://blog.rust-lang.org/feed.xml', type: 'feed' },
  { id: 'mariadb-news', programs: ['mariadb'], name: 'MariaDB Blog', url: 'https://mariadb.org/feed/', type: 'mariadb' },
  { id: 'java-news', programs: ['java'], name: 'Eclipse Adoptium News', url: 'https://adoptium.net/news/', type: 'adoptium' },
  { id: 'nginx-news', programs: ['nginx'], name: 'NGINX News', url: 'https://nginx.org/news.html', type: 'nginx' },
  { id: 'apache-httpd-news', programs: ['apache-httpd'], name: 'Apache HTTP Server Security', url: 'https://httpd.apache.org/security/vulnerabilities_24.html', type: 'apache' },
  { id: 'kubernetes-notices', programs: ['kubernetes'], name: 'Kubernetes Security', url: 'https://kubernetes.io/docs/reference/issues-security/official-cve-feed/feed.xml', type: 'feed', advisory: true },
];

const repositoryPrograms = new Map();
for (const { id } of securityPrograms) {
  const repository = repositories[id] ?? releases.find((item) => item.id === id)?.repository;
  if (!repository) continue;
  const programs = repositoryPrograms.get(repository) ?? [];
  programs.push(id);
  repositoryPrograms.set(repository, programs);
}

const githubSources = [...repositoryPrograms].flatMap(([repository, programs]) => {
  const id = programs[0];
  const name = securityPrograms.find((program) => program.id === id).name;
  return [
    { id: `${id}-github-advisories`, name: `${name} GitHub Security`, programs, repository,
      url: `https://api.github.com/repos/${repository}/security-advisories?state=published&sort=published&direction=desc&per_page=50`, type: 'github-advisories' },
    { id: `${id}-github-releases`, name: `${name} GitHub Releases`, programs, repository,
      url: `https://github.com/${repository}/releases.atom`, type: 'feed', releaseFeed: true },
  ];
});

export const securitySources = [...publisherSources, ...githubSources];
