document.addEventListener('DOMContentLoaded',function(){
 var q=document.getElementById('pkg-search'),o=document.getElementById('pkg-origin'),p=document.getElementById('pkg-pg'),cat=document.getElementById('pkg-category'),cnt=document.getElementById('pkg-count'),emp=document.getElementById('pkg-empty');
 if(!q)return;
 function apply(){var s=q.value.toLowerCase(),ov=o.value,pv=p.value,cv=cat?cat.value:'',shown=0,shownC=0,shownE=0;
  document.querySelectorAll('.pkg').forEach(function(el){
   var origins=el.dataset.origins||el.dataset.origin||'';
   var originOk=!ov||(' '+origins+' ').indexOf(' '+ov+' ')>=0;
   var pgPool=ov==='central'?(el.dataset.pgCentral||''):ov==='external'?(el.dataset.pgExternal||''):(el.dataset.pg||'');
   var pgOk=!pv||(' '+pgPool+' ').indexOf(' '+pv+' ')>=0;
   var ok=(!s||el.dataset.search.indexOf(s)>=0)&&originOk&&pgOk&&(!cv||(' '+el.dataset.categories+' ').indexOf(' '+cv+' ')>=0);
   el.style.display=ok?'':'none';if(ok){shown++;if(el.dataset.origin==='central')shownC++;else shownE++;}});
  if(cnt&&cnt.dataset.template){cnt.textContent=cnt.dataset.template.replace('{count}',String(shown)).replace('{central}',String(shownC)).replace('{external}',String(shownE));}
  if(emp){emp.style.display=shown===0?'':'none';}}
 [q,o,p,cat].filter(Boolean).forEach(function(el){el.addEventListener('input',apply);el.addEventListener('change',apply);});
 apply();
});
document.addEventListener('DOMContentLoaded',function(){
 var ja=document.documentElement.lang==='ja';
 document.querySelectorAll('pre').forEach(function(pre){
  var wrap=document.createElement('div');wrap.className='code-wrap';
  pre.parentNode.insertBefore(wrap,pre);wrap.appendChild(pre);
  var btn=document.createElement('button');btn.type='button';btn.className='copy-btn';
  btn.textContent=ja?'コピー':'Copy';
  btn.addEventListener('click',function(){
   var done=function(){btn.textContent=ja?'コピー済み':'Copied';setTimeout(function(){btn.textContent=ja?'コピー':'Copy';},1600);};
   if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(pre.innerText).then(done);}
   else{var ta=document.createElement('textarea');ta.value=pre.innerText;document.body.appendChild(ta);ta.select();document.execCommand('copy');ta.remove();done();}
  });
  wrap.appendChild(btn);
 });
});
