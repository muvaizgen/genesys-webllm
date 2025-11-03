/* public/js/detection_rules.js
 * Generic text-side detection & masking:
 *  - PAN (AAAAA9999A) with optional spaces/dashes, case-insensitive
 *  - Aadhaar (12 digits or 4-4-4 with Verhoeff)
 *  - Card (Luhn), Expiry, Email, Phone, simple Name
 * Exposes globals used by index.html:
 *   localDetect, applyEntityMasking, detailsFromEntities, renderMaskedWithHighlights, flagsFromEntities
 */

/* Aadhaar Verhoeff */
const VER_D=[[0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],[3,4,0,1,2,8,9,5,6,7],[4,0,1,2,3,9,5,6,7,8],[5,9,8,7,6,0,4,3,2,1],[6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],[8,7,6,5,9,3,2,1,0,4],[9,8,7,6,5,4,3,2,1,0]];
const VER_P=[[0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],[8,9,1,6,0,4,3,5,2,7],[9,4,5,3,1,2,6,8,7,0],[4,2,8,6,5,7,3,9,0,1],[2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]];
function verhoeffValid12(s){ if(!/^\d{12}$/.test(s))return false; let c=0,i=0; for(let pos=s.length-1; pos>=0; pos--,i++){ c=VER_D[c][VER_P[i%8][parseInt(s[pos],10)]];} return c===0; }

/* PAN validator (no separators, uppercase) */
function isPAN(core){ return /^[A-Z]{5}\d{4}[A-Z]$/.test(core); }

/* Generic helpers */
function luhnCheck(s){const d=(String(s).match(/\d/g)||[]).map(n=>+n);let t=0,a=false;for(let i=d.length-1;i>=0;i--){let x=d[i];if(a){x*=2;if(x>9)x-=9}t+=x;a=!a}return t%10===0}
function findCardNumbersStrict(t){const re=/(?:\d[ -]?){13,19}/g,out=[];let m;while((m=re.exec(t))){const raw=m[0],dg=(raw.match(/\d/g)||[]).join('');if(dg.length>=13&&dg.length<=19&&luhnCheck(dg))out.push({start:m.index,end:m.index+raw.length,type:'CARD',_why:'luhn'})}return out}
function findCardNumbersContext(t){const re=/\b((?:debit|credit)\s*card|card\s*(?:number|no\.?|#)?|cc)\b(?:[^0-9]{0,40})((?:\d[\s-]?){13,19}\d)/ig;const out=[];let m;while((m=re.exec(t))){const num=m[2];const start=t.indexOf(num,m.index);if(start>=0)out.push({start,end:start+num.length,type:'CARD',_why:'context'})}return out}
function findEmails(t){const re=/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi,o=[];let m;while((m=re.exec(t)))o.push({start:m.index,end:m.index+m[0].length,type:'EMAIL'});return o}
function findExpiry(t){const re=/\b(0[1-9]|1[0-2])\s*[\/\-]\s*(\d{2}|\d{4})\b/g,o=[];let m;while((m=re.exec(t)))o.push({start:m.index,end:m.index+m[0].length,type:'EXPIRY'});return o}
function findPhones(t){const re=/(?:\+?\d[ \-()]?){10,14}/g,o=[];let m;while((m=re.exec(t))){const raw=m[0],dg=(raw.match(/\d/g)||[]).join('');if(dg.length>=10&&dg.length<=14&&!luhnCheck(dg))o.push({start:m.index,end:m.index+raw.length,type:'PHONE'})}return o}
function findNamesByCue(t){const cues=[/name on the card is\s+([^\n\r]+)/i,/my name is\s+([^\n\r]+)/i,/name:\s*([^\n\r]+)/i];for(const re of cues){const m=t.match(re);if(m){const s=t.indexOf(m[1]);if(s>=0)return[{start:s,end:s+m[1].length,type:'NAME'}]}}return[]}

/* Aadhaar (text) */
function findAadhaar(t){
  const out=[]; if(!t) return out;
  const matches=[];
  matches.push(...t.matchAll(/\b\d{12}\b/g));
  matches.push(...t.matchAll(/\b(\d{4})[\s-]?(\d{4})[\s-]?(\d{4})\b/g));
  for(const m of matches){
    const raw=m[0]; const dg=(raw.match(/\d/g)||[]).join('');
    if(dg.length===12 && verhoeffValid12(dg)) out.push({start:m.index,end:m.index+raw.length,type:'AADHAAR'});
  }
  return out;
}

/* PAN (text) – generic: allow spaces/dashes, case-insensitive */
function findPANtext(t){
  const out=[]; if(!t) return out;
  const re=/\b([A-Z]{5})\s*[- ]?\s*(\d{4})\s*[- ]?\s*([A-Z])\b/ig;
  let m;
  while((m=re.exec(t))){
    const raw=m[0];
    // Also validate core without separators
    const core=(m[1]+m[2]+m[3]).toUpperCase();
    if(isPAN(core)) out.push({start:m.index,end:m.index+raw.length,type:'PAN'});
  }
  return out;
}

/* Merge-order and de-overlap */
function localDetect(t){
  const ents=[ ...findPANtext(t), ...findAadhaar(t), ...findNamesByCue(t), ...findExpiry(t),
               ...findCardNumbersStrict(t), ...findCardNumbersContext(t),
               ...findPhones(t), ...findEmails(t) ];
  ents.sort((a,b)=>a.start-b.start||((a._why==='luhn')?-1:1));
  const out=[]; let last=-1; for(const e of ents){ if(e.start>=last){ out.push({start:e.start,end:e.end,type:e.type}); last=e.end; } }
  return out;
}

/* Masking */
function maskNameKeepInitials(n){return String(n).replace(/\p{L}+/gu,w=>w.length<=1?'*':w[0]+'*'.repeat(w.length-1))}
function maskEmailKeepTwo(e){const m=String(e).match(/^([^@]+)@(.+)$/);if(!m)return'****@****.***';const[,l,d]=m;const k=l.slice(0,2);const ml='*'.repeat(Math.max(0,l.length-2));const p=d.split('.');const t=p.pop()||'com';const f=p.shift()||'e';const fh=f[0]+'*'.repeat(Math.max(0,f.length-1));return `${k}${ml}@${[fh,...p.map(s=>'*'.repeat(s.length)),t].filter(Boolean).join('.')}`}
function maskCard(orig){const ds=(String(orig).match(/\d/g)||[]).join('');return `**** **** **** ${ds.slice(-4)}`}
function maskPhone(orig){const ds=(String(orig).match(/\d/g)||[]).join('');return `${'*'.repeat(Math.max(0,ds.length-2))}${ds.slice(-2)}`}
function maskExpiry(){return'**/****'}
function maskByType(orig,t){
  switch(t){
    case'NAME':return maskNameKeepInitials(orig);
    case'EMAIL':return maskEmailKeepTwo(orig);
    case'CARD':return maskCard(orig);
    case'EXPIRY':return maskExpiry(orig);
    case'PHONE':return maskPhone(orig);
    case'AADHAAR':{const last4=String(orig).replace(/\D/g,'').slice(-4);return `**** **** **** ${last4}`;}
    case'PAN':{
      const s=String(orig).replace(/[^A-Za-z0-9]/g,''); // strip spaces/dashes
      // Keep first letter + last 4; mask the middle 5
      return s.slice(0,1)+'*'.repeat(Math.max(0,s.length-5))+s.slice(-4);
    }
    default:return'****';
  }
}

/* Apply masking */
function applyEntityMasking(text,ents){
  if(!ents||!ents.length)return{maskedText:text,changes:[]};
  let out='',i=0;const changes=[];
  for(const e of ents){
    out+=text.slice(i,e.start);
    const original=text.slice(e.start,e.end);
    const masked=maskByType(original,e.type);
    out+=masked; changes.push({type:e.type,original,masked,start:e.start,end:e.end});
    i=e.end;
  }
  out+=text.slice(i);
  return {maskedText:out,changes};
}

/* Flags/details for UI */
function flagsFromEntities(ents){
  const M={CARD:{cat:'PCI',sev:'high',label:'Card number'},EXPIRY:{cat:'PCI',sev:'medium',label:'Expiry date'},EMAIL:{cat:'PII',sev:'medium',label:'Email'},PHONE:{cat:'PII',sev:'medium',label:'Phone'},NAME:{cat:'PII',sev:'low',label:'Name'},AADHAAR:{cat:'Govt ID',sev:'high',label:'Aadhaar'},PAN:{cat:'Govt ID',sev:'high',label:'PAN'}};
  return (ents||[]).map(e=>({...M[e.type],type:e.type})).filter(Boolean);
}
function detailsFromEntities(ents){
  const present=new Set((ents||[]).map(e=>e.type));
  const order=['AADHAAR','PAN','NAME','EXPIRY','CARD','PHONE','EMAIL'];
  const map={AADHAAR:{ViolationType:'Govt ID exposure',Severity:'High',WhyViolation:'Aadhaar present'},PAN:{ViolationType:'Govt ID exposure',Severity:'High',WhyViolation:'PAN present'},NAME:{ViolationType:'PII exposure',Severity:'Low',WhyViolation:'Name is shared'},EXPIRY:{ViolationType:'PCI exposure',Severity:'Medium',WhyViolation:'Expiry date is present'},CARD:{ViolationType:'PCI exposure',Severity:'High',WhyViolation:'Card number is shared'},PHONE:{ViolationType:'PII exposure',Severity:'Medium',WhyViolation:'Phone number is shared'},EMAIL:{ViolationType:'PII exposure',Severity:'Medium',WhyViolation:'Email address is shared'}};
  const out=[]; for(const t of order){ if(present.has(t)) out.push(map[t]); }
  if(!out.length) out.push({ViolationType:'Safe',Severity:'None',WhyViolation:'No sensitive entities detected'});
  return out;
}

/* Rendering */
function esc(s){return String(s||'').replace(/[&<>"']/g,m=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]))}
function renderMaskedWithHighlights(text,ents){if(!ents||!ents.length) return esc(text);let h='',i=0;for(const e of ents){h+=esc(text.slice(i,e.start));const orig=text.slice(e.start,e.end);const m=maskByType(orig,e.type);h+=`<span class="hl">${esc(m)}</span>`;i=e.end}h+=esc(text.slice(i));return h}

/* Expose */
if(typeof window!=='undefined'){ window.localDetect=localDetect; window.applyEntityMasking=applyEntityMasking; window.detailsFromEntities=detailsFromEntities; window.renderMaskedWithHighlights=renderMaskedWithHighlights; window.flagsFromEntities=flagsFromEntities; }
