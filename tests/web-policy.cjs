const assert = require('node:assert/strict');
const fs = require('node:fs');
const {reviewSnapshot: review, compareReviews: compare} = new Function(
  fs.readFileSync(require('node:path').join(__dirname, '../web/policy.js'), 'utf8') + '\nreturn {reviewSnapshot,compareReviews};'
)();
const demo = ["HTTP/2 200","Content-Security-Policy: default-src 'self'; frame-ancestors 'none'",
"X-Content-Type-Options: nosniff","Referrer-Policy: strict-origin-when-cross-origin",
"Strict-Transport-Security: max-age=31536000","Permissions-Policy: geolocation=()","Set-Cookie: PRIVATE-SENTINEL"].join('\r\n');
const baseline=review(demo,'https');
assert.ok(baseline.every(x=>x.state==='observed'));
assert.ok(!JSON.stringify(baseline).includes('PRIVATE-SENTINEL'));
assert.equal(review('Strict-Transport-Security: max-age=31536000','http')[1].state,'not-assessed');
assert.equal(review('Strict-Transport-Security: max-age=0; max-age=1','https')[1].state,'review');
assert.equal(review("Content-Security-Policy-Report-Only: default-src 'self'",'https')[2].state,'review');
assert.equal(review("Content-Security-Policy: default-src 'none'",'https')[3].state,'review');
assert.equal(review('X-Content-Type-Options: nosniff\nX-Content-Type-Options: nosniff','https')[4].state,'review');
assert.deepEqual(compare(baseline,review(demo.replace('nosniff','other'),'https')).map(x=>x.id),['mime']);
for(const v of ['','line without colon','A: x\rInjected','A: ok\nHTTP/2 200','A: ok\n\nA: body','x'.repeat(33000)]) assert.throws(()=>review(v,'https'));
assert.equal(review("Content-Security-Policy: frame-ancestors https://partner.example\nX-Frame-Options: DENY",'https')[3].state,'review');
assert.equal(review("Content-Security-Policy: default-src 'self', frame-ancestors 'none'",'https')[3].state,'observed');
assert.equal(review("Content-Security-Policy: frame-ancestors https://partner.example; frame-ancestors 'none'",'https')[3].state,'review');
assert.equal(review("Content-Security-Policy-Report-Only: frame-ancestors https://partner.example\nX-Frame-Options: DENY",'https')[3].state,'observed');
assert.equal(review("Referrer-Policy: strict-origin, unknown-token",'https')[5].state,'observed');
assert.equal(review("Referrer-Policy: strict-origin\nReferrer-Policy: unsafe-url",'https')[5].state,'review');
console.log('20 browser-policy assertions passed.');
