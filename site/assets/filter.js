document.addEventListener('DOMContentLoaded',function(){
 var q=document.getElementById('pkg-search'),o=document.getElementById('pkg-origin'),p=document.getElementById('pkg-pg'),cat=document.getElementById('pkg-category');
 if(!q)return;
 function apply(){var s=q.value.toLowerCase(),ov=o.value,pv=p.value,cv=cat?cat.value:'';
  document.querySelectorAll('.pkg').forEach(function(el){
   var ok=(!s||el.dataset.search.indexOf(s)>=0)&&(!ov||el.dataset.origin===ov)&&(!pv||(' '+el.dataset.pg+' ').indexOf(' '+pv+' ')>=0)&&(!cv||(' '+el.dataset.categories+' ').indexOf(' '+cv+' ')>=0);
   el.style.display=ok?'':'none';});}
 [q,o,p,cat].filter(Boolean).forEach(function(el){el.addEventListener('input',apply);el.addEventListener('change',apply);});
});
