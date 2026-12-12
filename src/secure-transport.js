const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '::1']);

const INTERNAL_HOST_SUFFIXES = ['.local', '.internal', '.localhost'];

function normalizedHost(hostname = '') {
  return String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
}

function parseIPv4(host = '') {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(host || ''));
  if (!match) return null;
  const octets = match.slice(1).map((part) => Number(part));
  if (octets.some((octet) => !Number.isInteger(octet) || octet < 0 || octet > 255)) return null;
  return octets;
}

function isPrivateIPv4(octets = []) {
  const [a, b] = octets;
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local
  return false;
}

function mappedIPv4Octets(host = '') {
  const match = /^(?:::ffff:|(?:0{1,4}:){5}ffff:)(.+)$/.exec(String(host || ''));
  if (!match) return null;
  const tail = match[1];
  const dotted = parseIPv4(tail);
  if (dotted) return dotted;
  const groups = tail.split(':');
  if (groups.length !== 2) return null;
  const high = Number.parseInt(groups[0], 16);
  const low = Number.parseInt(groups[1], 16);
  if (!Number.isInteger(high) || high < 0 || high > 0xffff) return null;
  if (!Number.isInteger(low) || low < 0 || low > 0xffff) return null;
  return [high >> 8, high & 0xff, low >> 8, low & 0xff];
}

function isIPv6Loopback(host = '') {
  return host === '::1' || /^(?:0{1,4}:){7}0{0,3}1$/.test(host);
}

/**
 * True when a hostname targets the local machine, a private network, or an
 * internal (single-label / *.local / *.internal) service name.
 */
export function isPrivateOrLoopbackHost(hostname = '') {
  const normalized = String(hostname || '')
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, '');
  // Strip an IPv6 zone identifier (for example fe80::1%eth0).
  const host = normalized.includes(':') ? normalized.split('%')[0] : normalized;
  if (!host) return false;
  if (host === 'localhost' || isIPv6Loopback(host)) return true;
  const ipv4 = parseIPv4(host);
  if (ipv4) return isPrivateIPv4(ipv4);
  const mapped = mappedIPv4Octets(host);
  if (mapped) return isPrivateIPv4(mapped);
  if (host.includes(':')) {
    const hextet = Number.parseInt(host.split(':')[0], 16);
    if (Number.isInteger(hextet)) {
      if ((hextet & 0xfe00) === 0xfc00) return true; // fc00::/7 unique local
      if ((hextet & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
    }
    return false;
  }
  if (/^[a-z0-9-]+$/i.test(host)) return true; // single-label internal/container hostname
  return INTERNAL_HOST_SUFFIXES.some((suffix) => host.endsWith(suffix));
}

export function validateServiceUrl(value = '', label = 'service URL', { allowPrivateHttp = false } = {}) {
  let url;
  try {
    url = new URL(String(value || '').trim());
  } catch {
    throw new Error(`${label} must be a valid URL`);
  }
  if (url.username || url.password) throw new Error(`${label} must not include URL credentials`);
  if (!['http:', 'https:'].includes(url.protocol)) throw new Error(`${label} must use http or https`);
  if (url.protocol === 'http:' && !LOOPBACK_HOSTS.has(normalizedHost(url.hostname))) {
    if (allowPrivateHttp && isPrivateOrLoopbackHost(url.hostname)) return url;
    if (allowPrivateHttp) throw new Error(`${label} must use HTTPS outside loopback or private network HTTP`);
    throw new Error(`${label} must use HTTPS outside exact loopback HTTP`);
  }
  return url;
}

/**
 * Fetch a bearer-authenticated service without following redirects. A redirect
 * could forward the Authorization header to another origin, so it is rejected.
 */
export async function fetchService(url = '', init = {}, { fetchImpl = globalThis.fetch, label = 'service', allowPrivateHttp = false } = {}) {
  const safeUrl = validateServiceUrl(url, label, { allowPrivateHttp });
  if (typeof fetchImpl !== 'function') throw new Error(`${label} fetch unavailable`);
  const response = await fetchImpl(safeUrl.toString(), { ...init, redirect: 'manual' });
  const status = Number(response?.status || 0);
  if (status >= 300 && status < 400) throw new Error(`${label} redirects are not allowed`);
  return response;
}