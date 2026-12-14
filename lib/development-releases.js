import { publicUrl } from './http.js';
import { githubReleaseNotes } from './release-detail-links.js';
import { isoDate, newest } from './release-versions.js';

export async function readGitHubRelease(read, repository) {
  const data = await read(`https://api.github.com/repos/${repository}/releases?per_page=20`);
  return newest(data.filter((record) => !record.draft && !record.prerelease && record.published_at).map((record) => ({
    version: record.tag_name?.replace(/^v/, ''),
    releasedAt: isoDate(record.published_at),
    url: publicUrl(record.html_url) ?? `https://github.com/${repository}/releases`,
    notes: githubReleaseNotes(record, repository),
  })));
}

async function readArchiveRelease(read, index, filename, url) {
  const page = await read(index, 'html');
  return newest([...page.querySelectorAll('a[href]')].map((link) => ({
    version: filename.exec(link.getAttribute('href'))?.[1], releasedAt: null, url,
  })));
}

async function readTemurin(read, channel) {
  const api = 'https://api.adoptium.net/v3';
  const available = await read(`${api}/info/available_releases`);
  const feature = channel === 'LTS' ? available.most_recent_lts : available.most_recent_feature_release;
  if (!Number.isInteger(feature) || !available.available_releases?.includes(feature)) return null;

  const query = new URLSearchParams({
    architecture: 'x64', heap_size: 'normal', image_type: 'jdk', jvm_impl: 'hotspot', os: 'linux',
    page_size: '1', project: 'jdk', sort_method: 'DEFAULT', sort_order: 'DESC', vendor: 'eclipse',
  });
  const availableBuilds = await read(`${api}/assets/feature_releases/${feature}/ga?${query}`);
  const buildVersion = /^(\d+(?:\.\d+){0,3})\+(\d+)(?:-LTS|\.0\.LTS)?$/;
  return newest(availableBuilds.flatMap((record) => {
    const data = record.version_data;
    const match = buildVersion.exec(data?.openjdk_version) ?? buildVersion.exec(data?.semver);
    if (!match || Number(match[1].split('.')[0]) !== feature) return [];
    return [{
      version: `${match[1]}+${match[2]}`,
      releasedAt: isoDate(record.timestamp),
      url: publicUrl(record.release_link) ?? `https://adoptium.net/temurin/releases/?version=${feature}`,
    }];
  }), 'temurin');
}

export async function readDevelopmentRelease(item, read) {
  switch (item.source) {
    case 'python': {
      const url = 'https://www.python.org/downloads/';
      const page = await read(url, 'html');
      return newest([...page.querySelectorAll('li a[href*="/downloads/release/"]')].map((link) => {
        const date = link.closest('li')?.querySelector('.release-date')?.textContent.trim();
        return {
          version: link.textContent.trim().replace(/^Python\s+/i, ''),
          releasedAt: date ? isoDate(`${date} UTC`) : null,
          url: publicUrl(link.getAttribute('href'), url) ?? url,
        };
      }));
    }
    case 'temurin':
      return readTemurin(read, item.channel);
    case 'kotlin':
      return readGitHubRelease(read, 'JetBrains/kotlin');
    case 'dotnet': {
      const data = await read('https://raw.githubusercontent.com/dotnet/core/main/release-notes/releases-index.json', 'json');
      return newest(data['releases-index'].filter((record) => ['active', 'maintenance'].includes(record['support-phase'])
        && (item.channel !== 'LTS' || record['release-type'] === 'lts')).map((record) => ({
        version: record['latest-sdk'], releasedAt: null,
        url: `https://dotnet.microsoft.com/en-us/download/dotnet/${encodeURIComponent(record['channel-version'])}`,
      })));
    }
    case 'ruby': {
      const url = 'https://www.ruby-lang.org/en/downloads/releases/';
      const page = await read(url, 'html');
      return newest([...page.querySelectorAll('tr')].flatMap((row) => {
        const [version, date, , notes] = row.cells;
        if (!version || !date) return [];
        return [{
          version: version.textContent.trim().replace(/^Ruby\s+/i, ''),
          releasedAt: isoDate(date.textContent.trim()),
          url: publicUrl(notes?.querySelector('a[href]')?.getAttribute('href'), url) ?? url,
        }];
      }));
    }
    case 'swift': {
      const data = await read('https://www.swift.org/api/v1/install/releases.json');
      return newest(data.map((record) => ({
        version: /^swift-(\d+(?:\.\d+){1,2})-RELEASE$/.exec(record.tag)?.[1],
        releasedAt: isoDate(record.date), url: 'https://www.swift.org/install/',
      })));
    }
    case 'dart': {
      const data = await read('https://storage.googleapis.com/dart-archive/channels/stable/release/latest/VERSION');
      return { version: data.version, releasedAt: isoDate(data.date), url: 'https://dart.dev/get-dart/archive#stable-channel' };
    }
    case 'flutter': {
      const data = await read('https://storage.googleapis.com/flutter_infra_release/releases/releases_linux.json');
      const stable = data.releases.find((record) => record.channel === 'stable' && record.hash === data.current_release?.stable);
      return stable && { version: stable.version, releasedAt: isoDate(stable.release_date), url: 'https://docs.flutter.dev/install/archive' };
    }
    case 'gradle': {
      const data = await read('https://services.gradle.org/versions/current');
      return data.current && !data.broken
        ? { version: data.version, releasedAt: null, url: 'https://gradle.org/releases/' }
        : null;
    }
    case 'maven-central': {
      const data = await read(`https://repo.maven.apache.org/maven2/${item.artifact}/maven-metadata.xml`, 'xml');
      return newest([...data.querySelectorAll('versioning > versions > version')].map((entry) => ({
        version: entry.textContent.trim(), releasedAt: null, url: item.url,
      })));
    }
    case 'composer': {
      const data = await read('https://getcomposer.org/versions');
      return newest(data.stable.map(({ version }) => ({
        version, releasedAt: null, url: 'https://getcomposer.org/download/',
      })));
    }
    case 'yarn': {
      const data = await read('https://repo.yarnpkg.com/tags');
      return { version: data.latest?.stable, releasedAt: null, url: 'https://yarnpkg.com/getting-started/install' };
    }
    case 'rubygems': {
      const name = encodeURIComponent(item.package);
      const data = await read(`https://rubygems.org/api/v1/versions/${name}.json`);
      return newest(data.filter((record) => !record.prerelease && !record.yanked).map((record) => ({
        version: record.number,
        releasedAt: isoDate(record.created_at),
        url: `https://rubygems.org/gems/${name}/versions/${encodeURIComponent(record.number)}`,
      })));
    }
    case 'nginx': {
      const url = 'https://nginx.org/en/download.html';
      const page = await read(url, 'html');
      const elements = [...page.querySelectorAll('h1, h2, h3, h4, h5, h6, a[href]')];
      const start = elements.findIndex((element) => element.tagName !== 'A' && /^stable version$/i.test(element.textContent.trim()));
      if (start === -1) return null;
      for (const link of elements.slice(start + 1)) {
        if (link.tagName !== 'A') break;
        const version = /(?:^|\/)nginx-(\d+\.\d+\.\d+)\.tar\.gz$/.exec(link.getAttribute('href'))?.[1];
        if (version) return { version, releasedAt: null, url };
      }
      return null;
    }
    case 'apache-httpd':
      return readArchiveRelease(read, 'https://downloads.apache.org/httpd/',
        /(?:^|\/)httpd-(\d+\.\d+\.\d+)\.tar\.(?:gz|bz2)$/, 'https://httpd.apache.org/download.cgi');
    case 'docker-engine':
      return readArchiveRelease(read, 'https://download.docker.com/linux/static/stable/x86_64/',
        /(?:^|\/)docker-(\d+\.\d+\.\d+)\.tgz$/, 'https://docs.docker.com/engine/release-notes/');
    case 'kubernetes': {
      const version = (await read('https://dl.k8s.io/release/stable.txt', 'text')).trim().replace(/^v/, '');
      return { version, releasedAt: null, url: 'https://kubernetes.io/releases/' };
    }
    case 'github-latest': {
      const repository = item.repository;
      const record = await read(`https://api.github.com/repos/${repository}/releases/latest`);
      if (record.draft || record.prerelease || !record.published_at) return null;
      const prefix = item.tagPrefix ?? 'v';
      const tag = record.tag_name;
      return {
        version: tag?.startsWith(prefix) ? tag.slice(prefix.length) : tag,
        releasedAt: isoDate(record.published_at),
        url: publicUrl(record.html_url) ?? `https://github.com/${repository}/releases`,
        notes: githubReleaseNotes(record, repository),
      };
    }
    default:
      throw new Error('Unknown release source');
  }
}
