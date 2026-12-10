'use strict';
const $ = id => document.getElementById(id);
const demo = [
'HTTP/2 200',
'Content-Security-Policy: default-src \'self\'; frame-ancestors \'none\'',
'Strict-Transport-Security: max-age=31536000',
'X-Content-Type-Options: nosniff',
'Referrer-Policy: strict-origin-when-cross-origin',
'Permissions-Policy: geolocation=()'
].join('\n');
const label = {'observed':'Observed','review':'Review','not-assessed':'Not assessed'};
let latest = null, baseline = null;
const add = (parent,tag,value,cls) => {const el=document.createElement(tag);el.textContent=value;if(cls)el.className=cls;parent.append(el);return el;};
function redraw() {
  $('results').replaceChildren(); $('changes').replaceChildren();
  $('pin').disabled = !latest; $('export').disabled = !latest;
  if (!latest) $('summary').textContent = 'Review a snapshot to see seven configuration signals.';
  else {
    const count=state=>latest.filter(x=>x.state===state).length;
    $('summary').textContent = count('observed')+' observed · '+count('review')+' for review · '+count('not-assessed')+' not assessed';
    for(const item of latest){
      const row=add($('results'),'li','');row.dataset.state=item.state;
      add(row,'span',item.title,'signal');add(row,'span',label[item.state],'state'); add(row,'span',item.action,'detail');
    }
  }
  $('comparison').textContent = !baseline ? 'No baseline set. A baseline stays in memory until you clear or close the page.' : !latest ? 'Baseline set. Review another snapshot to compare.' : 'Compared by signal status only. Unchanged statuses do not imply identical policies.';
  if (baseline && latest) {
    const changes=compareReviews(baseline,latest);
    if(!changes.length) add($('changes'),'li','No signal statuses changed.');
    for(const c of changes) add($('changes'),'li',c.title+': '+label[c.before]+' → '+label[c.after]);
  }
}
function invalidate(){latest=null;$('notice').textContent='';redraw();}
$('headers').addEventListener('input',invalidate); $('transport').addEventListener('change',invalidate);
$('review').addEventListener('click',()=>{
  try{latest=reviewSnapshot($('headers').value,$('transport').value);$('notice').textContent='Review updated.';}
  catch(error){latest=null;$('notice').textContent=error.message;}
  redraw();
});
$('example').addEventListener('click',()=>{$('headers').value=demo;$('transport').value='https';invalidate();$('review').click();});
$('pin').addEventListener('click',()=>{if(latest){baseline=latest;$('notice').textContent='Baseline saved in this tab.';redraw();}});
$('clear').addEventListener('click',()=>{baseline=null;$('headers').value='';$('transport').value='unknown';invalidate();$('headers').focus();});
$('export').addEventListener('click',()=>{
  if(!latest)return;
  const report={format:'security-check/1', scope:'Response header configuration signals only', findings:latest, changes:baseline?compareReviews(baseline,latest):null};
  const url=URL.createObjectURL(new Blob([JSON.stringify(report,null,2)],{type:'application/json'}));
  const link=document.createElement('a');link.href=url;link.download='security-check-report.json';link.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
});
