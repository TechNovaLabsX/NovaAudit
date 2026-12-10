/* Offline response-header configuration review. No network or persistence. */
const LIMIT = 32768;
const RULES = [
  ['transport','HTTPS provenance','Record whether the response was obtained over HTTPS.'],
  ['hsts','Strict Transport Security','Review HSTS on the HTTPS origin; confirm rollout compatibility before enabling it.'],
  ['csp','Content Security Policy','Review the enforced policy and its directives against the application’s needs. Report-only is not an enforcement policy.'],
  ['frames','Framing policy','Review enforced frame-ancestors or an unambiguous X-Frame-Options value.'],
  ['mime','MIME sniffing','Review X-Content-Type-Options: nosniff.'],
  ['referrer','Referrer handling','Set an explicit referrer policy suitable for the application and its users.'],
  ['permissions','Browser feature policy','Review Permissions-Policy for features the application does not use.']
];
const SAFE = new Set(['strict-transport-security','content-security-policy','content-security-policy-report-only','x-frame-options','x-content-type-options','referrer-policy','permissions-policy']);
function parseSnapshot(input) {
  if (typeof input !== 'string' || input.length > LIMIT || /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(input)) throw Error('Use a plain-text snapshot, at most 32,768 characters.');
  const entries = new Map();
  let first = true, ended = false;
  for (const raw of input.split(/\r?\n/)) {
    if (raw.includes('\r')) throw Error('Use LF or CRLF for line endings.');
    if (!raw.trim()) { if (!first) ended = true; continue; }
    if (ended) throw Error('Only one response header block is supported.');
    if (first && /^HTTP\/(?:1\.[01]|2(?:\.0)?|3(?:\.0)?) [1-5]\d\d(?:[ \t].*)?$/.test(raw)) { first = false; continue; }
    first = false;
    const m = /^([!#$%&'*+.^_\x60|~0-9a-z-]+):[ \t]*(.*)$/i.exec(raw);
    if (!m) throw Error('Use one header per line. Do not include a body, folded lines or multiple response blocks.');
    const name=m[1].toLowerCase();
    if (SAFE.has(name)) {
      const list=entries.get(name) || [];
      list.push(m[2].trim().toLowerCase()); entries.set(name,list);
    }
  }
  if (first) throw Error('Enter a response header snapshot first.');
  return entries;
}
function reviewSnapshot(input, transport) {
  if (!['https','http','unknown'].includes(transport)) throw Error('Choose HTTPS, HTTP, or Unknown.');
  const h = parseSnapshot(input);
  const get = n => h.get(n) || [];
  const single = n => get(n).length === 1 ? get(n)[0] : '';
  const csp = get('content-security-policy');
  const cspObserved = csp.some(v => v.split(';').some(d => /^(?:default-src|script-src|style-src|object-src|base-uri|form-action|frame-ancestors|connect-src|img-src)(?:[ \t]+\S.*)$/.test(d.trim())));
  const frame = csp.some(v => v.split(';').some(d => /^frame-ancestors[ \t]+(?:'none'|'self')$/.test(d.trim())));
  const hsts = single('strict-transport-security').split(';').map(s => s.trim());
  const ages = hsts.filter(x => /^max-age(?:[ \t=]|$)/.test(x));
  const positive = ages.length === 1 && /^max-age[ \t]*=[ \t]*0*[1-9]\d*$/.test(ages[0]);
  const referrer = single('referrer-policy').split(',').at(-1)?.trim();
  const states = [
    transport === 'unknown' ? 'not-assessed' : transport === 'https' ? 'observed' : 'review',
    transport !== 'https' ? 'not-assessed' : positive ? 'observed' : 'review',
    cspObserved ? 'observed' : 'review',
    frame || /^(deny|sameorigin)$/.test(single('x-frame-options')) ? 'observed' : 'review',
    single('x-content-type-options') === 'nosniff' ? 'observed' : 'review',
    ['no-referrer','same-origin','strict-origin','strict-origin-when-cross-origin'].includes(referrer) ? 'observed' : 'review',
    /^[a-z][a-z0-9-]*[ \t]*=[ \t]*\(/.test(single('permissions-policy')) ? 'observed' : 'review'
  ];
  return RULES.map(([id,title,action],i) => ({id,title,state:states[i],action}));
}
function compareReviews(before, after) {
  const original = new Map(before.map(x => [x.id,x.state]));
  return after.filter(x => original.has(x.id) && original.get(x.id)!==x.state)
    .map(x => ({id:x.id,title:x.title,before:original.get(x.id),after:x.state}));
}
